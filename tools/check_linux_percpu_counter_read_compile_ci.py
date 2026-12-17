#!/usr/bin/env python3
"""Inactive collector for exactly two original58c counter-read compiler calls.

ACTUAL_BINDING freezes completed numeric evidence and separately reviewed
bound observer bytes. Before creating output, restoring bytes, loading any
project helper or starting any subprocess, all actual receipt, archive and
source-review gates must pass. The original bccb/bac/16cb/1c sources, source ABI,
compiler image, effects, limits, locks and profile are never patched here.
This derived artifact-only-v1 collector preserves the full raw files in four
nested data archives under the original96-member/64MiB/128MiB/24MiB gates.
The complete gzip is mandatory artifact data; only four original small
receipts/manifests plus its external transport descriptor are log exports.
Local checks are not a successful upload or independently verified remote
custody. Only the fixed bytes restorer and reviewed two-call observer are
child scripts. No source model, saved reviewer, VM compiler, linker, provider,
library, emitted subject, prelink entry or guest is invoked.
Count-read snapshot evidence does not authenticate READ_ONCE/atomic capture,
the count producer, configuration, caller selection, CPU/lock/SMP authority,
counter updates or publication.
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
OWN_PATH = "tools/check_linux_percpu_counter_read_compile_ci.py"
WORKFLOW = ".github/workflows/linux-percpu-counter-read-original-compile.yml"
ORIGINAL_OBSERVER = "tools/check_linux_percpu_counter_read_objects.py.in"
BOUND_OBSERVER = "tools/check_linux_percpu_counter_read_objects_bound.py.in"
RESTORER = "tools/restore_linux_vm_commit_policy_views_compiler.py.in"
COMPILE_CATALOG = "compatibility/linux-percpu-counter-read-compile-inputs.json"
COMPILE_PEER = "validation/linux-percpu-counter-read-compile-source-8180/root-source-review.json"
BOUND_ROOT_REVIEW = "validation/linux-percpu-counter-read-compile-bound-8180/root-source-review.json"
SAVED_CI_CATALOG = "validation/linux-percpu-counter-read-saved-review-ci-8180/source-catalog.json"
SAVED_CI_PEER = "validation/linux-percpu-counter-read-saved-review-ci-8180/root-source-review.json"
ROOT_SAVED_CUSTODY = "validation/linux-percpu-counter-read-saved-review-ci-50042163283/root-custody-review.json"
RESTORATION_CONTRACT = "compatibility/linux-percpu-counter-read-compile-evidence-restoration.json"
MODEL_PREFIX = "validation/linux-percpu-counter-read-source-model-ci-50028407932/"
MODEL_REPORT = MODEL_PREFIX + "original-model-report.json"
MODEL_CI_REPORT = MODEL_PREFIX + "original-ci-report.json"
MODEL_MANIFEST = MODEL_PREFIX + "archive-manifest.json"
MODEL_BASE64 = MODEL_PREFIX + "evidence.tar.gz.b64"
TOOL_MANIFEST = "validation/brk-mlock-original-compile-8180/archive-manifest.json"
TOOL_REPORT = "validation/brk-mlock-original-compile-8180/original-report.json"
SOURCE_PATH = "src/linux_percpu_counter_read.hepta"
ABI_PATH = "compatibility/linux-percpu-counter-read-abi.json"
MODEL_DRIVER = "tools/check_linux_percpu_counter_read_source.py"
MODEL_CORE = "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py"
VIEWS_SHA = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
TRANSPORT_MODE = "artifact-only-v1"
ACTUAL_BINDING = {
  "schema": "heptakernel.linux-percpu-counter-read-compile-ci-actual-binding.v1",
  "status": "ACTUAL_SAVED_DATA_REVIEW_AND_BOUND_OBSERVER_FROZEN",
  "qualifications": {
    "path": "compatibility/linux-percpu-counter-read-compile-prerequisites.json",
    "identity": {
      "bytes": 3402,
      "sha256": "b36884512cf723cf755ac8e320946992622fed26788f311efdb4ac1a0740f4b6",
      "git_blob": "c78c8ea0806709eeb5bb19dd96e9b521b9f72cdf"
    }
  },
  "bound_observer": {
    "path": "tools/check_linux_percpu_counter_read_objects_bound.py.in",
    "identity": {
      "bytes": 41658,
      "sha256": "426da664d4cb70347503284969e922ad00237c764c266b98b21f0fa725dc9d3c",
      "git_blob": "bac053ca64fabc82da8bf939411a16ed5f8711f0"
    }
  },
  "bound_observer_review": {
    "path": "validation/linux-percpu-counter-read-compile-bound-8180/independent-review.json",
    "identity": {
      "bytes": 13639,
      "sha256": "7f192542fb72ec2b14e197cd0deba020a5fdce9cca91d5b9cf2b195a217bbc23",
      "git_blob": "abc8f4aa1aa161074a8c98e9025113d11a003c5f"
    }
  },
  "saved_review": {
    "run_id": 50042163283,
    "job_id": 154266859331,
    "run_attempt": 1,
    "source_commit": "128ffbd407bdadd1006c3cf4d771010224e6499b",
    "job_step_count": 10,
    "artifact": {
      "id": 17111261431,
      "name": "linux-percpu-counter-read-saved-review-ci",
      "size_in_bytes": 3229670,
      "digest": "sha256:9397dc4ac69334026b3000584e102767a119fdd081f392c124403cf01ae1e212"
    },
    "files": {
      "api-run.json": {
        "path": "validation/linux-percpu-counter-read-saved-review-ci-50042163283/official-run.json",
        "identity": {
          "bytes": 13829,
          "sha256": "9241067ddb7d7d2c4e2ad9a526515db82911c4e9e9a829896bdd8a1cd5e13ab7",
          "git_blob": "2cca4ef87164b03fb03fdbed5bdad23f27a7201b"
        }
      },
      "api-jobs.json": {
        "path": "validation/linux-percpu-counter-read-saved-review-ci-50042163283/official-jobs.json",
        "identity": {
          "bytes": 2953,
          "sha256": "bf08758e69ac32876b024d7f4cb6b561c7e4f05549b93559ce5300a4ad6dce9e",
          "git_blob": "a00a1621d801507ab8f02d69e12b17e5f4ad5f98"
        }
      },
      "api-artifacts.json": {
        "path": "validation/linux-percpu-counter-read-saved-review-ci-50042163283/official-artifacts.json",
        "identity": {
          "bytes": 790,
          "sha256": "1ffb62e6df3bfca2d123a6b0f9eba9377070439d59d5439fc8b398e736e716f6",
          "git_blob": "ee0b8ccafac8e0e72359cfdb2a2c2abbdb0b2c51"
        }
      },
      "job.log": {
        "path": "validation/linux-percpu-counter-read-saved-review-ci-50042163283/job.log",
        "identity": {
          "bytes": 2325550,
          "sha256": "248beb5ecdaccd2c922dcd5dc2fb1553b50021dba287d9e7036da7c52e720386",
          "git_blob": "857e98f92faa537fc6f09e76dc330dd1cc1923e0"
        }
      },
      "evidence.tar.gz.b64": {
        "path": "validation/linux-percpu-counter-read-saved-review-ci-50042163283/evidence.tar.gz.b64",
        "identity": {
          "bytes": 2142557,
          "sha256": "d383bbf130929c1be7212329bd3be3c549e67a1633f378c5d8409f44989c1562",
          "git_blob": "a7f036c50e7045055eb10a42563ac05765507409"
        }
      },
      "archive-manifest.json": {
        "path": "validation/linux-percpu-counter-read-saved-review-ci-50042163283/archive-manifest.json",
        "identity": {
          "bytes": 11457,
          "sha256": "8fea3b84a9f457025389635d2d8528ae2b346c08c0a96bdf6956e68b497e516d",
          "git_blob": "c662c59eeda6212330544fbc47f9a5bf68005c37"
        }
      }
    },
    "review_report": {
      "bytes": 16306,
      "sha256": "58fc0744d63c73e6b7044dabf90fd90fbcf82934d52b2a970c4b17a26c9b02c2",
      "git_blob": "a1c27941eac3e3435d3ed8b2419b03488460ce19"
    },
    "ci_report": {
      "bytes": 24110,
      "sha256": "e2f4047f39ed8db93d23be1b038b303284a53f581a026df004251c2dd4a56409",
      "git_blob": "3fe231fc37f0b8d76d0c2c0652404f9f84091028"
    }
  }
}
FIXED_INPUTS = {
  "compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "compatibility/linux-percpu-counter-read-abi.json": {
    "bytes": 9810,
    "sha256": "9e098945692c6eb390b774a73d9150fd475a34a1cb1b6ededc4510848c1643ee",
    "git_blob": "743884a9dd93a5e10b3edea882c61d7148bbc1f4"
  },
  "compatibility/linux-percpu-counter-read-config-map.json": {
    "bytes": 4668,
    "sha256": "a9c7ae41493f710bf22ef89d5e5847c7a76df4bfe108df7f4eb780c638fa385f",
    "git_blob": "eeb08ea7c6fe3a76500a39e0c762ee1399716986"
  },
  "compatibility/linux-percpu-counter-read-source-relation.json": {
    "bytes": 18966,
    "sha256": "1a51bc68711a0a5f65cc241e32a0282e7d1fe2d4e48c6f05b3539e9ff0699dbd",
    "git_blob": "988d89e3a5e3fc8ec4ecffc81c55f580744611ab"
  },
  "docs/linux-percpu-counter-read.md": {
    "bytes": 5868,
    "sha256": "6fd650892c9f1d62ceef7a6907784e539f4e4ed2dbebe5923323b9dfc218ec54",
    "git_blob": "32762740ebed69c9b9df23cca67646ea9df334d0"
  },
  "src/linux_percpu_counter_read.hepta": {
    "bytes": 5192,
    "sha256": "c9911c542dcaac1af41015eb19776cb5076763a7d671566c91b4a36aae8f6af7",
    "git_blob": "194197f3b1a5be924c018c2ea7ea2894670f3e2c"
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
  "tools/check_linux_may_expand_vm_objects.py": {
    "bytes": 12723,
    "sha256": "bc8ac9d2ef96acfc562af7f35f020bda50c70c0708082eafba4491e7aa5e945a",
    "git_blob": "4c9c16caa292419779b567bfd588154a9f847b0d"
  },
  "tools/check_linux_percpu_counter_add_batch_source.py": {
    "bytes": 59071,
    "sha256": "e77d90e049885a1a98ee944adc072c950cb144ded8f604ddc91f8f352906ba92",
    "git_blob": "a2cc6067424a9c5b299002a22133f69cc2dea5bf"
  },
  "tools/check_linux_percpu_counter_fold_objects.py.in": {
    "bytes": 38248,
    "sha256": "bf80a5fc6aeb1f0f8b0d0fe951c435dd94b37ae71b419697347ecee092fd1a44",
    "git_blob": "0cb194ca704c9c2bd8e7095a53b6f50889444d44"
  },
  "tools/check_linux_percpu_counter_read_source.py": {
    "bytes": 54095,
    "sha256": "03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe",
    "git_blob": "07d3ba97b118ee5e5527a475d13b1b05acf84aaa"
  },
  "tools/check_linux_vm_commit_policy_objects.py.in": {
    "bytes": 32516,
    "sha256": "947cf2d158ef5a0cfefb5678b4022a0b252831b30a4dad4fea65ebc301861d14",
    "git_blob": "37c3192d71850b00ed29487ea2eca3924be0170c"
  },
  "tools/check_linux_vm_committed_as_batch_objects.py.in": {
    "bytes": 35182,
    "sha256": "0bc014c70046da586fed261233a96dc01f3026b11671e4e496c72178d87d0fde",
    "git_blob": "6290864e2e3d2d776c5a132c0d50686367733417"
  },
  "tools/restore_disk_init_stack_original_compilers.py.in": {
    "bytes": 12532,
    "sha256": "6bebc5de120fc531b3feefd18ee465f07019258db909a66e645c800ba65e9f33",
    "git_blob": "7bbe5fd4b43e6ccb6e84d47b322e01e3644fda0a"
  },
  "tools/restore_linux_vm_commit_policy_views_compiler.py.in": {
    "bytes": 12428,
    "sha256": "0b68572c64b11041bbdd8d0aebf704f2f7f672cb8e8277a5bbe7747f8a3728ab",
    "git_blob": "1c4428deba4c90d10159d0b0e405b1edd75a105e"
  },
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
    "bytes": 44786,
    "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b",
    "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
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
  "validation/linux-percpu-counter-read-model-source-8180/independent-review.json": {
    "bytes": 11923,
    "sha256": "15f7055c2fcb059e402d47d82e49ee95a22fa57ce3ffdb93b10fcc7f9160b386",
    "git_blob": "2b34bd54d7144cb796fc7195c0fe3ed2a4e53b5d"
  },
  "validation/linux-percpu-counter-read-model-source-8180/root-source-review.json": {
    "bytes": 21316,
    "sha256": "83ceab898e5fcf5f5e9097dc4bb13cbb2158716b043b41f643a81163afd72140",
    "git_blob": "17a87c5ef30cf08885e4246bfdc16bfad6ad5cd9"
  },
  "validation/linux-percpu-counter-read-source-8180/delivery-manifest.json": {
    "bytes": 12143,
    "sha256": "73f8dcb6b74c72c3130f78ba6058bc60dbf228db7d2e417504e0f64011910b79",
    "git_blob": "9a778a99b30bf8c3fc0c06de5e9fed588c6c2f52"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/hepta/tools/hia_selfhost_effects.py": {
    "bytes": 13948,
    "sha256": "7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf",
    "git_blob": "63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/compatibility/hia-link-views-toolchain-lock.json": {
    "bytes": 2823,
    "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67",
    "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/compatibility/linux-percpu-counter-fold-abi.json": {
    "bytes": 5882,
    "sha256": "6c8d3381f2a68d60f2ff34c3fb6eb2345e0d2ad6917832fa17666a6d74c90d61",
    "git_blob": "77bb4ddcdea54d521fa13224f9e5acdbae75ca29"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/src/linux_percpu_counter_fold.hepta": {
    "bytes": 5300,
    "sha256": "c2f1e7ad951fbdf696e96d6623b10eb7232451b9031a146976dda4a1f14c8efe",
    "git_blob": "33a2d22c66ee75466e992dd2f8aa278023b9ebe7"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/tools/hia_link_scalar_overlay.py": {
    "bytes": 17992,
    "sha256": "6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872",
    "git_blob": "6fff5b8c428dc19e03d46b1f9bcfbc885e651275"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/heptakernel/tools/hia_link_views_overlay.py": {
    "bytes": 13305,
    "sha256": "81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b",
    "git_blob": "3b0ec64518bfa5b52eeb11fd8fafe14bad0728db"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/linux/include/linux/percpu_counter.h": {
    "bytes": 6977,
    "sha256": "4a107bc381b3b5425b8ff441f7487d97ba6883dc6f5b426c4bd361ad7cbef896",
    "git_blob": "3a44dd1e33d241589fce9fb8b629cd6fa32c6a12"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/linux/lib/percpu_counter.c": {
    "bytes": 10932,
    "sha256": "2c26e67751f939dfb21ff6221884280ae84a2a94a54de4468fb9dc8746130d6d",
    "git_blob": "2891f94a11c654958fb52f8d965d06b62719500c"
  },
  "validation/linux-percpu-counter-read-source-8180/inputs/linux/mm/util.c": {
    "bytes": 43965,
    "sha256": "4dfcce2b8fa8f18c350565950a10248b3590e3d3c0c9335fef6d47daa7a9e1f2",
    "git_blob": "bf0513d1d3d0866759c84340ba892c338849c3c8"
  },
  "validation/linux-percpu-counter-read-source-review-8180/independent-review.json": {
    "bytes": 13614,
    "sha256": "fde16cc5fbfd200622e4e93b51ece0f6106a19320219c8a5ea5fc53efc3b009b",
    "git_blob": "434175e3f69df7ab3d566dd2601152aa19db09be"
  },
  "validation/linux-vm-committed-as-batch-compile-source-8180/independent-source-review.json": {
    "bytes": 8881,
    "sha256": "dd60e625f3a6fd10bd05a62b235f03a41e496b14b392be8739031905fb92b001",
    "git_blob": "4b74750602b936ad9d536cf58003e41c05422817"
  },
  "validation/linux-vm-committed-as-batch-compile-source-8180/root-source-review.json": {
    "bytes": 14516,
    "sha256": "6e5856455d6198e723a8a549edc7578645c441ed1ce8681602f3d71b937cf410",
    "git_blob": "9f3063122380833a48456a71ad67fa936977c330"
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
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/official-run.json": {
    "bytes": 14051,
    "sha256": "8b44a9cee5de5568378d746e65901ea3bd3063418018af1d25db1e61f1a5da82",
    "git_blob": "5f537003dab7a08a49a2f1d4e6146a63f44ee2e0"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/official-jobs.json": {
    "bytes": 2974,
    "sha256": "5d9ee63c55cc88dbb975b0f2c64e90d991928c59079d2f742199820fad47c772",
    "git_blob": "598f631282df12e5de0cfb1b1a899b240a488571"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/official-artifacts.json": {
    "bytes": 790,
    "sha256": "bf264eba5cfe03a19c779c082f26333b6842c2354e4876055e989b81f2fd5005",
    "git_blob": "4f0f1f1ff9d01e3efbc82eb1c181df2dd8ce4be6"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/job.log": {
    "bytes": 969812,
    "sha256": "5c7730b10e9c75787214bac3f7ceb53754e1793dc6cd6e507684ee80b763e15b",
    "git_blob": "6cf547e46c5120dc92db9ff42f308b726ee0965f"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/archive-manifest.json": {
    "bytes": 14317,
    "sha256": "d2a14ff8dd48bcf0a84e91b128b384d230bcd08d96225e5979567ec56f089883",
    "git_blob": "f5e6f67f052b8bbd0f9c55865892679cef9a45f6"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/evidence.tar.gz.b64": {
    "bytes": 823061,
    "sha256": "eab8a37efa709f2b98988237ffb02959d5f524587e071a5acfc1df31a2c80158",
    "git_blob": "ac896f1bb37bf4f773bd533b9d3fd229d1ac5bee"
  },
  "tools/check_linux_percpu_counter_read_objects.py.in": {
    "bytes": 41596,
    "sha256": "5b1af74e4425d925f43b61a5a88eb0744db75bc454634b07caf0ec372b971603",
    "git_blob": "bccb776740a40360265b38ea1d5ee19f404f50f0"
  },
  "compatibility/linux-percpu-counter-read-compile-inputs.json": {
    "bytes": 15872,
    "sha256": "c1ef85c21826e3bb3b78b5280ecacebe07278b6d9efe15e1b1898c1096bc0359",
    "git_blob": "16cb48b233f42cab1be0403f61a05930f6a475dd"
  },
  "tools/check_linux_percpu_counter_read_source_ci.py": {
    "bytes": 34753,
    "sha256": "93cb96b0128d13062663f7f2a52275fbb6a775f835e499ace18584ac1828bd8d",
    "git_blob": "0f7c30356f97e84411f076f10b4429c31e7dca58"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/original-model-report.json": {
    "bytes": 18246,
    "sha256": "be6a0cfc2f9e0c72e60abab892ba6898af977b069171514bd26d7f7202da2deb",
    "git_blob": "0dfa94616e140aef7f8e7caed2f6a8ed2d4b1b9e"
  },
  "validation/linux-percpu-counter-read-source-model-ci-50028407932/original-ci-report.json": {
    "bytes": 29019,
    "sha256": "193738f50c8c66f7d09c5aba9f7b4b7bd68d602b3268fd63a45cc0d7e5738a26",
    "git_blob": "a255962a4d0ec624b4aa691c2e8bf4ee0faf7b0a"
  },
  "validation/linux-percpu-counter-read-compile-source-8180/root-source-review.json": {
    "bytes": 13641,
    "sha256": "5b823dbb330f3cccfaed94cf599d3cf08021f247451871b9c28d40a6dca99de2",
    "git_blob": "cc3e850c168ef550db1ad59ea8c2d302a75cef16"
  },
  "validation/linux-percpu-counter-read-saved-review-ci-8180/source-catalog.json": {
    "bytes": 22581,
    "sha256": "277514a90b9fb464c35bcd667cff418922ae8a82a92648f559aaf7fa0209f12b",
    "git_blob": "868d3f30bb074897bd2590a40d770ac78d78f85f"
  },
  "validation/linux-percpu-counter-read-saved-review-ci-8180/root-source-review.json": {
    "bytes": 29784,
    "sha256": "1f4dee39ea58ff707a6c49a1358355391109bfe44147b7d68b36d4cbed94014e",
    "git_blob": "5a8a75a38f7ac81b985eabb7c93b50637a478de6"
  },
  "validation/linux-percpu-counter-read-saved-review-ci-50042163283/root-custody-review.json": {
    "bytes": 49464,
    "sha256": "1fde5ac1d114d2ef8a268867cba1fc102e0377dc445b8fd3bff05592a640ea56",
    "git_blob": "54b306a436f087a261f20d247d2e166b97636ac8"
  },
  "compatibility/linux-percpu-counter-read-compile-evidence-restoration.json": {
    "bytes": 23269,
    "sha256": "ec61904736cd6720fce97e1a26ee1bd6417518c69abfbf4411e9b2ca48b4a717",
    "git_blob": "e475bcc33ff464d4f5f415c5b59d795881ec9433"
  },
  "validation/linux-percpu-counter-read-compile-bound-8180/root-source-review.json": {
    "bytes": 31124,
    "sha256": "879960b12cb193c63b96f708c73bebb8c21ec5e5ed5b62951cd1139cc108af51",
    "git_blob": "b2a119e8366bac0f7a85ee5e5527a82623ddebf3"
  }
}
PHASE_TIMEOUT_SECONDS = {"restore": 300, "objects": 600}
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
# Preserve original1db archive limits at every layer. The outer packet has
# 18 members; its four complete data archives contain 78,49,74,24 members. These
# recover all 235 logical original files without an enlarged flat-archive gate.
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
CI_SCHEMA = "heptakernel.linux-percpu-counter-read-original-compile-artifact-only-ci.v1"
FILE_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_READ_ARTIFACT_COMPILE_FILE_V1"
PART_MARKER = "HEPTAKERNEL_PERCPU_COUNTER_READ_ARTIFACT_COMPILE_PART_V1"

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
    manifest = {"schema": "heptakernel.linux-percpu-counter-read-original-compile-ci-archive.v1",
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
    file_marker = "HEPTAKERNEL_PERCPU_COUNTER_READ_SAVED_REVIEW_FILE_V1"
    part_marker = "HEPTAKERNEL_PERCPU_COUNTER_READ_SAVED_REVIEW_PART_V1"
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

def verify_official_evidence(raw, binding):
    run, jobs, artifacts = (exact_json(raw[name]) for name in
                            ("api-run.json", "api-jobs.json", "api-artifacts.json"))
    need(type(binding["run_id"]) is int and binding["run_id"] > 0
         and type(binding["job_id"]) is int and binding["job_id"] > 0
         and binding["run_attempt"] == 1
         and re.fullmatch(r"[0-9a-f]{40}", binding["source_commit"]), "frozen actual CI identity")
    need(run["id"] == binding["run_id"] and run["run_attempt"] == binding["run_attempt"]
         and run["head_sha"] == binding["source_commit"] and run["head_branch"] == "codex/hia-shared-vm-8180"
         and run["event"] == "push" and run["status"] == "completed" and run["conclusion"] == "success"
         and run["path"] == ".github/workflows/linux-percpu-counter-read-saved-review.yml"
         and run["repository"]["full_name"] == "TrillionniumFoundation/HeptaKernel",
         "actual successful original saved-review run")
    need(jobs["total_count"] == len(jobs["jobs"]) == 1, "complete one-job official API")
    job = jobs["jobs"][0]
    need(job["id"] == binding["job_id"] and job["run_id"] == run["id"]
         and job["head_sha"] == run["head_sha"] and job["run_attempt"] == run["run_attempt"]
         and job["status"] == "completed" and job["conclusion"] == "success",
         "successful exact original job, not a partial PASS log")
    need(type(binding["job_step_count"]) is int and 0 < binding["job_step_count"] <= 32
         and len(job["steps"]) == binding["job_step_count"]
         and all(step["status"] == "completed" and step["conclusion"] == "success"
                 for step in job["steps"]), "complete original successful step list")
    need(artifacts["total_count"] == len(artifacts["artifacts"]) == 1,
         "complete original artifact API listing")
    artifact = artifacts["artifacts"][0]
    observed = {key: artifact[key] for key in ("id", "name", "size_in_bytes", "digest")}
    need(observed == binding["artifact"] and artifact["expired"] is False
         and artifact["workflow_run"]["id"] == run["id"]
         and artifact["workflow_run"]["head_sha"] == run["head_sha"]
         and re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"]),
         "original official artifact attribution, not a downloaded outer-ZIP claim")
    return {"run_id": run["id"], "job_id": job["id"], "run_attempt": run["run_attempt"],
            "source_commit": run["head_sha"], "artifact_API_observation": observed,
            "outer_artifact_ZIP_downloaded_or_verified_here": False}

def original_model_packet(saved):
    files, packed, manifest = decode_packet(
        saved[MODEL_MANIFEST], saved[MODEL_BASE64],
        "heptakernel.linux-percpu-counter-read-model-ci-archive.v1", 51)
    need(files["model/report.json"] == saved[MODEL_REPORT]
         and files["report.json"] == saved[MODEL_CI_REPORT], "two complete original model receipts")
    model, ci = exact_json(saved[MODEL_REPORT]), exact_json(saved[MODEL_CI_REPORT])
    need(model["schema"] == "heptakernel.linux-percpu-counter-read-source-model.v1"
         and model["status"] == "SOURCE_MODEL_NUMERIC_PASS"
         and model["source"] == FIXED_INPUTS[SOURCE_PATH]
         and model["ordinary_case_count"] == 1080
         and model["actual_invocations"] == {"attempts": 1086, "returns": 1080,
                                            "source_entries": 1080, "preentry_refusals": 6},
         "observed original model receipt, not new model execution")
    need(ci["schema"] == "heptakernel.linux-percpu-counter-read-source-model-ci.v1"
         and ci["status"] == "PASS" and ci["source_commit"] == "b0b47767909a99b32fe58ca137d7e80849a0a701"
         and ci["original_model_report"] == identity(saved[MODEL_REPORT]),
         "same actual successful original model packet")
    need(ci["artifacts_excluding_ci_report"] ==
         {name: row for name, row in manifest["members"].items() if name != "report.json"},
         "complete original 50-file pre-receipt inventory")
    model_files = {name[6:]: raw for name, raw in files.items() if name.startswith("model/")}
    wanted = {**model["artifact_inventory"],
              "report.json": {**identity(saved[MODEL_REPORT]), "mode": 0o600}}
    need(len(model_files) == len(wanted) == 24
         and {name: {**identity(raw), "mode": 0o600} for name, raw in model_files.items()} == wanted,
         "all twenty-four exact original model files before restoration")
    need(model["source_input_count"] == len(model["source_inputs"]) == 19,
         "complete original model input count")
    for name, expected in model["source_inputs"].items():
        need(identity(model_files["inputs/" + checked_name(name)]) == expected,
             "original model input byte identity")
    return model_files, {"original_model_receipt": identity(saved[MODEL_REPORT]),
                         "original_CI_receipt": identity(saved[MODEL_CI_REPORT]),
                         "complete_original_packet": identity(packed),
                         "original_packet_regular_members": 51,
                         "restored_model_regular_members": 24}

def saved_review_packet(saved, binding, catalog):
    original = {}
    for name, row in binding["files"].items():
        original[name] = saved[row["path"]]
    official = verify_official_evidence(original, binding)
    files, packed, manifest = decode_packet(
        original["archive-manifest.json"], original["evidence.tar.gz.b64"],
        "heptakernel.linux-percpu-counter-read-saved-review-ci-archive.v1", 42)
    review_raw, ci_raw = files["review/report.json"], files["report.json"]
    need(identity(review_raw) == exact_id(binding["review_report"])
         and identity(ci_raw) == exact_id(binding["ci_report"]),
         "future actual raw saved-review and CI receipts are explicitly frozen")
    expected_exports = {"evidence.tar.gz": packed,
                        "archive-manifest.json": original["archive-manifest.json"],
                        "run/report.json": ci_raw, "run/review/report.json": review_raw}
    verify_log_exports(original["job.log"], expected_exports)
    ci, result = exact_json(ci_raw), exact_json(review_raw)
    expected_inputs = {row["path"]: exact_id(row) for row in catalog["CI_source_inputs"]}
    expected_evidence = {row["evidence_path"]: {
        "repository_path": row["repository_path"], "identity": exact_id(row)}
        for row in catalog["original_raw_evidence_inputs"]}
    need(type(catalog["CI_source_inputs"]) is list
         and len(catalog["CI_source_inputs"]) == len(expected_inputs) == 29
         and type(catalog["original_raw_evidence_inputs"]) is list
         and len(catalog["original_raw_evidence_inputs"]) == len(expected_evidence) == 6,
         "unique paths from the original fixed array catalogs, without rewriting them")
    expected_names = {"inputs/" + checked_name(name) for name in expected_inputs}
    expected_names |= {"evidence/" + checked_name(name) for name in expected_evidence}
    expected_names |= {"review/report.json", "review/checked-records.jsonl",
                       "driver.stdout", "driver.stderr", "invocation-start.json",
                       "invocation-result.json", "report.json"}
    need(len(expected_inputs) == 29 and len(expected_evidence) == 6
         and set(files) == expected_names and len(expected_names) == 42,
         "exact complete saved-review source/evidence/output closure")
    for name, wanted in expected_inputs.items():
        need(identity(files["inputs/" + name]) == exact_id(wanted),
             "original successful saved-review source: " + name)
    for name, item in expected_evidence.items():
        raw = saved[item["repository_path"]]
        need(files["evidence/" + name] == raw and identity(raw) == exact_id(item["identity"]),
             "original model custody bytes were preserved by saved-review CI")
    need(ci["schema"] == "heptakernel.linux-percpu-counter-read-saved-review-ci.v1"
         and ci["status"] == "PASS" and ci["repository"] == "TrillionniumFoundation/HeptaKernel"
         and ci["source_ref"] == "refs/heads/codex/hia-shared-vm-8180"
         and ci["source_commit"] == official["source_commit"]
         and ci["source_input_count"] == 29 and ci["inputs"] == expected_inputs
         and ci["original_evidence_input_count"] == 6
         and ci["original_evidence_inputs"] == {
             name: exact_id(item["identity"]) for name, item in expected_evidence.items()},
         "actual successful saved-review CI report attribution and all inputs")
    need(ci["saved_reviewer_spawn_attempts"] == ci["saved_reviewer_process_starts"] == 1
         and ci["command"]["exit_code"] == 0 and ci["command"]["timeout_seconds"] == 2400
         and ci["command"]["environment"] == {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"},
         "one original pure-data reviewer process only")
    for name in ("original_source_model_process_starts", "original_fixture_module_imports",
                 "author_process_starts", "compiler_processes", "linker_processes",
                 "native_subject_entries", "provider_entries", "library_loads",
                 "native_prelink_entries", "guest_entries"):
        need(type(ci[name]) is int and ci[name] == 0, "no additional old execution: " + name)
    for name in ("runtime_activation", "new_HIA_interpreter_or_validator",
                 "original_HIA_parser_or_source_model_or_driver_invoked",
                 "numeric_oracle_executed_by_collector"):
        need(ci[name] is False, "saved-review CI scope: " + name)
    need(ci["full_linux_acceptance"] == "HOLD"
         and ci["saved_review_report"] == identity(review_raw)
         and ci["saved_review_regular_files"] == 2
         and ci["original_model_receipt"] == identity(saved[MODEL_REPORT])
         and ci["original_CI_receipt"] == identity(saved[MODEL_CI_REPORT])
         and ci["original_ordinary_records"] == 1080
         and ci["original_preentry_alias_records"] == 6
         and ci["all_original_saved_records_reviewed"] == 1086
         and ci["all_51_original_archive_members_checked_by_child"] is True,
         "actual saved-data result does not replace or rewrite the original model result")
    expected_artifacts = {name: row for name, row in manifest["members"].items() if name != "report.json"}
    need(ci["artifacts_excluding_ci_report"] == expected_artifacts and len(expected_artifacts) == 41,
         "complete original saved-review artifact inventory")
    need(ci["saved_review_artifacts"] == {
        name[7:]: row for name, row in manifest["members"].items() if name.startswith("review/")},
        "both original saved-review outputs bound by the original parent receipt")
    start, finish = (exact_json(files[name]) for name in ("invocation-start.json", "invocation-result.json"))
    declared = {key: ci["command"][key] for key in ("argv", "cwd", "environment", "timeout_seconds")}
    need(start["schema"] == "heptakernel.percpu-counter-read-saved-review-invocation-start.v1"
         and finish["schema"] == "heptakernel.percpu-counter-read-saved-review-invocation-result.v1"
         and start["command"] == finish["command"] == declared
         and start["driver"] == exact_id(catalog["child"])
         and finish["spawn_attempts"] == finish["process_starts"] == 1 and finish["exit_code"] == 0
         and finish["cleanup_errors"] == []
         and finish["elapsed_seconds"] == ci["command"]["elapsed_seconds"],
         "original start/result observations cover the one completed pure-data child")
    for field, member in (("invocation_start", "invocation-start.json"),
                          ("invocation_result", "invocation-result.json")):
        need(ci[field] == identity(files[member]), "original invocation identity")
    for name in ("stdout", "stderr"):
        need(ci[name] == finish[name] == identity(files["driver." + name]),
             "complete original command stream")
    need(files["driver.stderr"] == b"", "successful original pure-data stderr")
    need(result["schema"] == "heptakernel.linux-percpu-counter-read-saved-data-review.v1"
         and result["status"] == "SAVED_DATA_NUMERIC_REVIEW_PASS"
         and result["reviewer_source"] == exact_id(catalog["child"])
         and result["original_model_receipt"] == identity(saved[MODEL_REPORT])
         and result["original_CI_receipt"] == identity(saved[MODEL_CI_REPORT])
         and result["all_original_source_and_evidence_bytes_reread"] is True
         and result["original_JSON_or_trace_bytes_modified"] is False,
         "actual independent saved-data review of these exact original receipts")
    for name in ("new_HIA_parser_calls", "new_HIA_source_model_calls", "original_driver_calls",
                 "author_calls", "compiler_calls", "linker_calls", "native_subject_entries",
                 "native_libraries_loaded", "provider_entries", "guest_entries"):
        need(type(result[name]) is int and result[name] == 0, "saved-data-only review: " + name)
    need(result["runtime_activation"] is False and result["genuine_accounting_observed"] is False
         and result["live_CPU_or_lock_authority_authenticated"] is False
         and result["live_SMP_or_atomicity_qualified"] is False
         and result["actual_percpu_or_vm_committed_as_publication"] is False
         and all(result[key] is False for key in (
             "actual_READ_ONCE_or_atomic_read_qualified",
             "actual_count_producer_authenticated", "actual_configuration_authenticated",
             "actual_caller_export_selection_qualified", "live_lock_IRQ_migration_qualified",
             "actual_counter_update"))
         and result["full_linux_acceptance"] == "HOLD", "no live or broad kernel qualification")
    count = result["saved_data"]
    need(count["ordinary_records"] == 1080 and count["preentry_alias_records"] == 6
         and count["all_saved_records"] == 1086 and count["new_HIA_entries"] == 0,
         "all actual ordinary and pre-entry records were independently checked")
    need(result["checked_records"] == identity(files["review/checked-records.jsonl"]),
         "complete original independent review record transcript")
    lines = [exact_json(line) for line in files["driver.stdout"].decode("ascii").splitlines()]
    need(len(lines) == 11, "complete original 10 progress lines and final summary")
    for row, completed in zip(lines[:-1], range(100, 1087, 100)):
        need(row == {"event": "saved-percpu-counter-read-records-reviewed",
                     "completed_saved_records": completed, "new_HIA_entries": 0},
             "actual progress belongs to completed saved records")
    need(lines[-1] == {"status": "SAVED_DATA_NUMERIC_REVIEW_PASS",
                      "report": identity(review_raw), "saved_records_reviewed": 1086,
                      "new_HIA_entries": 0}, "original final saved-review summary")
    return review_raw, {"official_success": official, "raw_review": identity(review_raw),
                        "raw_CI_receipt": identity(ci_raw), "archive": identity(packed),
                        "regular_members": 42, "all_four_original_log_exports_equal": True,
                        "new_numeric_review_or_HIA_execution_here": False}

def source_inputs(binding):
    need(type(binding) is dict and set(binding) == {
        "schema", "status", "qualifications", "bound_observer", "bound_observer_review", "saved_review"},
        "PENDING: complete frozen actual qualification/bound-observer/CI descriptor required")
    need(binding["schema"] == "heptakernel.linux-percpu-counter-read-compile-ci-actual-binding.v1"
         and binding["status"] == "ACTUAL_SAVED_DATA_REVIEW_AND_BOUND_OBSERVER_FROZEN",
         "PENDING: no planned review can unlock compilation")
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "fixed active collector path")
    saved = {}
    def take(relative, wanted):
        checked_name(relative)
        need(relative not in saved, "distinct original input path")
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == exact_id(wanted), "whole fixed input: " + relative)
        saved[relative] = raw
        return raw
    need(len(FIXED_INPUTS) == 67, "complete static restoration/source custody")
    for relative, wanted in sorted(FIXED_INPUTS.items()):
        take(relative, wanted)
    catalog = exact_json(saved[COMPILE_CATALOG])
    need(catalog["fixed_file_count"] == len(catalog["fixed_files"]) == 34, "unchanged read16cb closure")
    for row in catalog["fixed_files"]:
        need(exact_id(row) == FIXED_INPUTS[row["path"]], "old observer input pin remains exact")
    compile_peer = exact_json(saved[COMPILE_PEER])
    need(compile_peer["schema"] == "heptakernel.linux-percpu-counter-read-compile-root-source-review.v1"
         and compile_peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and compile_peer["blocking_findings"] == []
         and exact_id(compile_peer["candidate"]) == identity(saved[ORIGINAL_OBSERVER]),
         "existing full original-observer review")
    saved_catalog, saved_peer = exact_json(saved[SAVED_CI_CATALOG]), exact_json(saved[SAVED_CI_PEER])
    need(saved_catalog["CI_source_input_count"] == 29 and saved_catalog["original_raw_evidence_input_count"] == 6
         and saved_catalog["staged_source"]["git_blob"] == "bad41cd8b245e8705ec6d9fc7abf30f36d39c4e1"
         and saved_catalog["staged_workflow"]["git_blob"] == "2cea6ba8227edf4dc4894204d4701b21f3b7f32c"
         and saved_peer["schema"] == "heptakernel.linux-percpu-counter-read-saved-ci-root-source-review.v1"
         and saved_peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and saved_peer["blocking_findings"] == []
         and exact_id(saved_peer["candidate"]) == exact_id(saved_catalog["staged_source"])
         and exact_id(saved_peer["workflow"]) == exact_id(saved_catalog["staged_workflow"]),
         "fixed independently reviewed saved-data CI source contract")
    actual = binding["saved_review"]
    need(set(actual) == {"run_id", "job_id", "run_attempt", "source_commit", "job_step_count",
                         "artifact", "files", "review_report", "ci_report"}
         and set(actual["files"]) == {"api-run.json", "api-jobs.json", "api-artifacts.json",
                                     "job.log", "archive-manifest.json", "evidence.tar.gz.b64"},
         "six complete original future successful-review custody files")
    for role, item in sorted(actual["files"].items()):
        need(set(item) == {"path", "identity"}, "frozen actual custody input shape")
        take(item["path"], item["identity"])
    for name in ("qualifications", "bound_observer", "bound_observer_review"):
        row = binding[name]
        need(set(row) == {"path", "identity"}, "frozen actual binding input shape")
        take(row["path"], row["identity"])
    need(binding["bound_observer"]["path"] == BOUND_OBSERVER,
         "only the fixed separately reviewed one-literal bound observer")
    qualifications_raw = saved[binding["qualifications"]["path"]]
    qualifications = exact_json(qualifications_raw)
    original, bound = saved[ORIGINAL_OBSERVER], saved[BOUND_OBSERVER]
    old = b"PREREQUISITES_SHA = None\n"
    new = ("PREREQUISITES_SHA = " + repr(identity(qualifications_raw)["sha256"]) + "\n").encode("ascii")
    need(original.count(old) == 1 and bound.count(new) == 1
         and bound.replace(new, old, 1) == original,
         "whole bound observer inverse equals originalbccb; never patch at runtime")
    bound_review = exact_json(saved[binding["bound_observer_review"]["path"]])
    need(bound_review["schema"] == "heptakernel.linux-percpu-counter-read-compile-bound-independent-review.v1"
         and bound_review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and bound_review["blocking_findings"] == []
         and exact_id(bound_review["baseline"]) == identity(original)
         and exact_id(bound_review["source"]) == identity(bound)
         and exact_id(bound_review["qualifications"]) == identity(qualifications_raw)
         and exact_id(bound_review["restoration"]) == identity(saved[RESTORATION_CONTRACT])
         and bound_review["source_relation_check"]["complete_inverse"] is True
         and bound_review["source_relation_check"]["all_sixteen_definitions_unchanged"] is True
         and bound_review["source_relation_check"][
             "original_compiler_profile_effects_lock_allowlist_validator_or_helper_modified"] is False
         and exact_id(bound_review["complete_input_binding"]["compiler_source_catalog"]) ==
             identity(saved[COMPILE_CATALOG])
         and bound_review["complete_input_binding"]["complete_source_catalog_paths"] == 34
         and bound_review["complete_input_binding"]["every_fixed_source_identity_fresh_full_remote_readback"] is True,
         "independent source review covers the exact bound observer, qualification and restoration bytes")
    bound_root = exact_json(saved[BOUND_ROOT_REVIEW])
    need(bound_root["schema"] == "heptakernel.linux-percpu-counter-read-compile-bound-root-source-review.v1"
         and bound_root["status"] == "STATIC_SOURCE_REVIEW_PASS" and bound_root["blocking_findings"] == []
         and exact_id(bound_root["source"]) == identity(bound)
         and exact_id(bound_root["qualification"]) == identity(qualifications_raw)
         and exact_id(bound_root["restoration"]) == identity(saved[RESTORATION_CONTRACT])
         and exact_id(bound_root["source_derivation"]["baseline"]) == identity(original)
         and exact_id(bound_root["source_derivation"]["source"]) == identity(bound)
         and bound_root["baseline_root_review"]["git_blob"] == identity(saved[COMPILE_PEER])["git_blob"]
         and exact_id(bound_root["independent_review"]) ==
             identity(saved[binding["bound_observer_review"]["path"]])
         and len(bound_root["fixed_source_readbacks"]) == 34
         and {row["path"]: exact_id(row) for row in bound_root["fixed_source_readbacks"]} ==
             {row["path"]: exact_id(row) for row in catalog["fixed_files"]}
         and bound_root["source_derivation"]["patch_count"] == 1
         and bound_root["source_derivation"]["full_forward_equal"] is True
         and bound_root["source_derivation"]["full_inverse_equal"] is True
         and len(bound_root["source_derivation"]["unchanged_definitions"]) == 16,
         "separate exact root binding review; JSON must be a single object, never double-parsed")
    model_files, model_custody = original_model_packet(saved)
    review_raw, review_custody = saved_review_packet(saved, actual, saved_catalog)
    restoration = exact_json(saved[RESTORATION_CONTRACT])
    need(restoration["schema"] == "heptakernel.linux-percpu-counter-read-compile-evidence-restoration.v1"
         and restoration["status"] == "SOURCE_ONLY_EXACT_ORIGINAL_EVIDENCE_MAPPING"
         and exact_id(restoration["qualification"]) == identity(qualifications_raw)
         and exact_id(restoration["bound_observer"]) == identity(bound)
         and restoration["exact_restored_regular_files"] == 25
         and restoration["model_regular_files"] == 24
         and restoration["saved_review_regular_files"] == 1,
         "fixed twenty-four-plus-one original evidence restoration contract")
    model_rows, review_rows = restoration["model_files"], restoration["saved_review_files"]
    need(len(model_rows) == 24
         and all(row["archive_member"] == "model/" + checked_name(row["relative_path"])
                 and row["destination"] == "source-model/" + row["relative_path"] for row in model_rows)
         and {row["relative_path"]: {**exact_id(row), "mode": row["mode"]} for row in model_rows}
             == {name: {**identity(raw), "mode": 0o600} for name, raw in model_files.items()}
         and review_rows == [{"archive_member": "review/report.json", "relative_path": "report.json",
                              "destination": "saved-review/report.json", **identity(review_raw), "mode": 0o600}],
         "all twenty-five restored names, original bytes and modes equal the frozen mapping")
    need(restoration["original_model_packet"]["regular_members"] == 51
         and restoration["original_model_packet"]["gzip"] == model_custody["complete_original_packet"]
         and restoration["original_saved_review_packet"]["regular_members"] == 42
         and restoration["original_saved_review_packet"]["gzip"] == review_custody["archive"],
         "both whole original compressed envelopes agree with the fixed restoration contract")
    need(qualifications["schema"] == "heptakernel.linux-percpu-counter-read-compile-prerequisites.v1"
         and qualifications["status"] == "ACTUAL_SOURCE_MODEL_AND_SAVED_DATA_REVIEW_FROZEN"
         and qualifications["source"] == FIXED_INPUTS[SOURCE_PATH]
         and qualifications["source_abi"] == FIXED_INPUTS[ABI_PATH]
         and qualifications["original_model_core"] == FIXED_INPUTS[MODEL_CORE],
         "actual positive qualification of the exact original source and original model")
    need(qualifications["model_directory"] == "source-model"
         and qualifications["model_report"] == {"path": "source-model/report.json",
                                                "identity": identity(saved[MODEL_REPORT])}
         and qualifications["model_driver"] == {
             "path": "source-model/inputs/" + MODEL_DRIVER,
             "identity": identity(model_files["inputs/" + MODEL_DRIVER])}
         and qualifications["independent_saved_data_review"] == {
             "path": "saved-review/report.json", "identity": identity(review_raw)},
         "fixed exact raw restoration paths, without historical-path aliases")
    need(qualifications["actual_model_counts"] == {
             "ordinary_case_count": 1080, "attempts": 1086, "returns": 1080,
             "source_entries": 1080, "preentry_refusals": 6}
         and qualifications["actual_schema_and_status"] == {
             "model_report_schema": "heptakernel.linux-percpu-counter-read-source-model.v1",
             "model_report_status": "SOURCE_MODEL_NUMERIC_PASS",
             "independent_saved_data_review_schema":
                 "heptakernel.linux-percpu-counter-read-saved-data-review.v1",
             "independent_saved_data_review_status": "SAVED_DATA_NUMERIC_REVIEW_PASS"},
         "observed actual counts and exact original schema/status contract")
    custody = exact_json(saved[ROOT_SAVED_CUSTODY])
    need(custody["schema"] == "heptakernel.linux-percpu-counter-read-saved-review-ci-root-custody.v1"
         and custody["status"] == "COMPLETE_ORIGINAL_SAVED_REVIEW_CUSTODY_PASS"
         and custody["blocking_findings"] == []
         and exact_id(custody["original_reports"]["saved_data"]) == identity(review_raw)
         and exact_id(custody["original_reports"]["parent"]) == review_custody["raw_CI_receipt"]
         and exact_id(custody["original_reports"]["model"]) == identity(saved[MODEL_REPORT])
         and exact_id(custody["original_reports"]["model_CI"]) == identity(saved[MODEL_CI_REPORT])
         and custody["original_reports"]["all_retained_exact_original_bytes"] is True
         and custody["original_CI"]["run"] == actual["run_id"]
         and custody["original_CI"]["job"] == actual["job_id"]
         and custody["original_CI"]["head"] == actual["source_commit"]
         and custody["original_CI"]["steps"] == 10
         and custody["original_CI"]["all_steps_success"] is True
         and custody["complete_current_archive"]["all_members_byte_hash_and_mode_checked"] is True
         and custody["complete_current_archive"]["member_count"] == 42
         and custody["complete_current_archive"]["archive"] == review_custody["archive"]
         and len(custody["complete_current_members"]) == 42
         and len(custody["all_original35_fixed_readbacks"]) == 35
         and custody["fixed_input_checks"]["source_inputs"] == 29
         and custody["fixed_input_checks"]["evidence_inputs"] == 6
         and custody["fixed_input_checks"]["all42_archive_paths_and_modes_bound"] is True
         and custody["fixed_input_checks"]["original_parent_41_member_inventory_exact"] is True
         and custody["fixed_input_checks"]["original_report_bytes_retained"] is True
         and custody["saved_record_binding"]["rows"] == 1086
         and custody["saved_record_binding"]["ordinary"] == 1080
         and custody["saved_record_binding"]["alias"] == 6
         and custody["saved_record_binding"]["ledger_events"] == 2172
         and custody["method"]["original_JSON_and_trace_not_reserialized"] is True,
         "same exact original read saved-review archive custody checked by root")
    for relative in (OWN_PATH, WORKFLOW):
        need(relative not in saved, "separate collector/workflow source")
        saved[relative] = read(safe_path(ROOT, relative))
    need(len(saved) == 78, "67 frozen inputs +9 actual bindings +collector/workflow")
    return saved, model_files, review_raw, qualifications_raw, {
        "original_model": model_custody, "actual_saved_review": review_custody,
        "bound_observer": identity(bound), "bound_observer_review": identity(
            saved[binding["bound_observer_review"]["path"]]),
        "qualification": identity(qualifications_raw),
        "evidence_restoration_contract": identity(saved[RESTORATION_CONTRACT]),
        "bound_observer_root_review": identity(saved[BOUND_ROOT_REVIEW]),
        "all_qualification_bytes_checked_before_output_or_process": True}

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
    start_raw = serialized({"schema": "heptakernel.percpu-counter-read-compile-invocation-start.v1",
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
        result = {"schema": "heptakernel.percpu-counter-read-compile-invocation-result.v1",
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

def verify_restored(run, saved):
    root = run / "toolchains"
    raw = read(root / "report.json")
    receipt, files = exact_json(raw), inventory(root)
    need(receipt["schema"] == "heptakernel.linux-vm-commit-policy-original-views-restore.v1"
         and receipt["status"] == "PASS" and receipt["all_262_tar_members_byte_bound"] is True
         and receipt["all_698_logical_identities_byte_bound"] is True
         and receipt["selected_restored_file_count"] == 44
         and receipt["original_toolchain_file_counts"] == {"ordinary": 43}
         and receipt["all_restored_files_mode_0600"] is True
         and receipt["all_inputs_reread"] is True and receipt["all_saved_input_copies_reread"] is True,
         "complete original bytes-only restoration")
    need(receipt["scope"] == {"compiler_calls": 0, "linker_calls": 0, "native_entries": 0,
         "library_loads": 0, "source_model_entries": 0, "guest_runs": 0, "restored_files_executed": 0},
         "restoration has no executable phase")
    old = exact_json(saved[TOOL_MANIFEST])
    need(receipt["archive"] == old["archive"]
         and receipt["archive_manifest"] == FIXED_INPUTS[TOOL_MANIFEST]
         and receipt["historical_compile_report"] == FIXED_INPUTS[TOOL_REPORT],
         "unchanged b74 archive and old original-compilation receipt")
    need(len(files) == 49 and receipt["artifacts"] ==
         {name: row for name, row in files.items() if name != "report.json"}
         and len(receipt["restored"]) == 44 and all(row["mode"] == 0o600 for row in files.values()),
         "all 49 original restoration files are complete non-executable data")
    originals = {"restore.py": saved[RESTORER], "archive-manifest.json": saved[TOOL_MANIFEST],
                 "original-compile-report.json": saved[TOOL_REPORT]}
    for name, expected in originals.items():
        need(read(root / "inputs" / name) == expected, "same complete original custody copy")
    need(set(receipt["saved_input_copies"]) == {
        "restore.py", "archive-manifest.json", "original-compile-report.json", "custody.json"},
        "four original retained custody copies")
    for name, wanted in receipt["saved_input_copies"].items():
        need(identity(read(root / "inputs" / name)) == exact_id(wanted),
             "original saved custody bytes")
    for name, wanted in receipt["restored"].items():
        need(exact_id(files[name]) == exact_id(wanted), "all selected original members bound")
    prior_raw = read(root / "original-views-report.json")
    need(identity(prior_raw) == {
        "bytes": 109944, "git_blob": "d14416ff0c043df0a1601db5f5aefe31740ab074",
        "sha256": "98b8062e34f950e832d4a70c9a0dbed9cf3afd4b88162957221f89e2a2a5c494"},
        "exact historical original views qualification")
    prior = exact_json(prior_raw)
    need(prior["status"] == "PASS" and prior["native_compilations"] == 2
         and len(prior["compiler_inputs"]) == 43, "old actual views receipt scope")
    expected = {"ordinary/" + name: {**exact_id(row), "mode": 0o600}
                for name, row in prior["compiler_inputs"].items()}
    need({name: row for name, row in files.items() if name.startswith("ordinary/")} == expected,
         "exact original 43-file views directory without extras")
    for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        need(files["ordinary/" + name]["bytes"] == 810457
             and files["ordinary/" + name]["sha256"] == VIEWS_SHA,
             "four retained original58c images; all remain mode0600")
    summary = exact_json(read(run / "invocations" / "restore.stdout"))
    need(summary == {"status": "PASS", "restored_files": 44,
                     "compiler_calls": 0, "restored_files_executed": 0},
         "original restoration stdout belongs to the fixed positive receipt")
    return raw, files

def verify_objects(run, saved, model_files, review_raw, qualifications_raw, restored_raw, restored_files):
    root = run / "objects"
    raw = read(root / "report.json")
    result, files = exact_json(raw), inventory(root)
    need(result["schema"] == "heptakernel.linux-percpu-counter-read-original-objects.v1"
         and result["status"] == "PASS" and result["actual_original_compiler_calls"] == 2
         and result["original_toolchain_files_reread"] == 43
         and result["all_inputs_reread"] is True and result["all_saved_input_copies_reread"] is True
         and result["original_command_streams_reread_unchanged"] is True,
         "two original compiler calls and complete original readbacks")
    need(result["scope"] == {"linker_calls": 0, "bootstrap_calls": 0, "VM_compiler_calls": 0,
         "native_prelink_entries": 0, "subject_entries": 0, "provider_entries": 0, "library_loads": 0,
         "guest_executions": 0, "source_model_entries": 0, "runtime_activation": False,
         "genuine_accounting_observed": False, "candidate_stack_bounds_measured": False,
         "live_CPU_or_lock_authority_authenticated": False,
         "live_SMP_or_atomicity_qualified": False,
         "actual_percpu_or_vm_committed_as_publication": False,
         "actual_READ_ONCE_or_atomic_read_qualified": False,
         "actual_count_producer_authenticated": False,
         "actual_configuration_authenticated": False,
         "actual_caller_export_selection_qualified": False,
         "live_lock_IRQ_migration_qualified": False, "actual_counter_update": False,
         "full_linux_acceptance": "HOLD"}, "exact original compiler-only qualification")
    need(set(result["profiles"]) == {"ordinary"}, "only the original ordinary profile")
    state = result["profiles"]["ordinary"]
    names = ("native_linux_percpu_counter_read_snapshot",
             "native_linux_percpu_counter_read_positive_smp_snapshot")
    need(state["source"] == FIXED_INPUTS[SOURCE_PATH]
         and state["source_abi"] == FIXED_INPUTS[ABI_PATH]
         and state["expected_signatures"] == {"exports": {name: [[6, 7], 3, 14, 0] for name in names},
                                             "imports": {}}
         and state["source_argument_words_by_export"] == {name: 4 for name in names}
         and state["unchanged_original_profile_and_allowlist"] is True
         and state["source_or_compiler_rewritten"] is False and state["VM_compiler_used"] is False
         and state["complete_outputs_identical"] is True
         and state["ordinary_metadata_complete_readback"] is True,
         "same two four-word effects14 exports; original profile checks remain intact")
    binary = read(root / "ordinary/inputs/original-compiler")
    need(len(binary) == 810457 and identity(binary)["sha256"] == VIEWS_SHA
         and identity(binary) == state["original_compiler"]
         and binary == read(run / "toolchains/ordinary/compiler-rebuilt-2"),
         "only the original retained compiler is executable")
    source, abi_raw = saved[SOURCE_PATH], saved[ABI_PATH]
    need(read(root / "ordinary/inputs/source.hepta") == source
         and read(root / "ordinary/inputs/source-abi.json") == abi_raw,
         "unchanged entire HIA source and ABI input")
    obj = read(root / "ordinary/original.o")
    need(identity(obj) == state["object"] and len(result["commands"]) == 2,
         "complete saved original object and two commands")
    for number, command in enumerate(result["commands"], 1):
        label = "ordinary-compile-" + str(number)
        need(command["label"] == label
             and command["argv"] == [str(root / "ordinary/inputs/original-compiler")]
             and command["cwd"] == str(root / "ordinary")
             and command["environment"] == {"PATH": "", "LC_ALL": "C"}
             and command["stdin"] == identity(source) and command["timeout_seconds"] == 120
             and command["started"] is True and command["exit_code"] == 0,
             "one exact empty-PATH original58c invocation per repeat")
        need(read(root / "ordinary" / (label + ".stdout")) == obj
             and read(root / "ordinary" / (label + ".stderr")) == b"",
             "both complete original outputs equal the unmodified saved object")
        for stream in ("stdout", "stderr"):
            need(identity(read(root / "ordinary" / (label + "." + stream))) == command[stream],
                 "whole original compiler command-stream identity")
    layout = state["canonical_layout"]
    need(layout["complete_canonical_layout_checked"] is True
         and layout["complete_metadata_checked"] is True
         and layout["metadata"]["bytes"] == 672
         and {row["name"] for row in layout["export_spans"]} == set(names)
         and len(layout["export_spans"]) == 2, "original complete canonical object check")
    text_n = exact_id(layout["text"])["bytes"]
    need(0 < text_n < len(obj) - 64 and identity(obj[64:64 + text_n]) == layout["text"],
         "complete original text bytes without loading them")
    def words(values):
        return b"".join(value.to_bytes(8, "little") for value in values)
    metadata = b"HIALVW01" + words((1, 2, 320))
    for index, name in enumerate(names):
        metadata += words((2, len(name), 2, 3, 14)) + words((6, 7) + (0,) * 14)
        metadata += name.encode("ascii").ljust(128, b"\0") + words((index + 2, 0, 1))
    need(len(metadata) == 672 and identity(metadata) == layout["metadata"]
         and len(obj) >= 1184 and obj[-1184:-512] == metadata
         and int.from_bytes(obj[40:48], "little") == len(obj) - 512,
         "whole effects14 two-record metadata and original canonical section-table tail")
    expected_copies = {}
    for row in exact_json(saved[COMPILE_CATALOG])["fixed_files"]:
        expected_copies["inputs/repo/" + row["path"]] = saved[row["path"]]
    expected_copies.update({
        "inputs/observer.py.in": saved[BOUND_OBSERVER],
        "inputs/source-catalog.json": saved[COMPILE_CATALOG],
        "inputs/prerequisites.json": qualifications_raw,
        "inputs/restoration.json": restored_raw,
        "inputs/original-views-report.json": read(run / "toolchains/original-views-report.json"),
        "inputs/evidence/source-model-driver.py": model_files["inputs/" + MODEL_DRIVER],
        "inputs/evidence/source-model-independent-review.json": review_raw,
        "ordinary/inputs/source.hepta": source, "ordinary/inputs/source-abi.json": abi_raw,
        "ordinary/inputs/original-compiler": binary})
    for name, data in model_files.items():
        expected_copies["inputs/evidence/source-model/" + name] = data
    copy_ids = {}
    for name, expected in expected_copies.items():
        mode = 0o500 if name == "ordinary/inputs/original-compiler" else 0o600
        need(read(root / name) == expected, "whole original observer snapshot: " + name)
        copy_ids[name] = {**identity(expected), "mode": mode}
    need(len(copy_ids) == 68 and result["saved_input_copies"] == copy_ids,
         "all 68 original observer input copies remain exact")
    need(result["artifacts"] == {name: row for name, row in files.items() if name != "report.json"}
         and len(files) == 74, "complete original 73 artifacts plus raw receipt")
    expected_files = {**copy_ids, "ordinary/original.o": {**identity(obj), "mode": 0o600},
                      "report.json": {**identity(raw), "mode": 0o600}}
    for command in result["commands"]:
        for stream in ("stdout", "stderr"):
            expected_files["ordinary/" + command["label"] + "." + stream] = {
                **command[stream], "mode": 0o600}
    need(files == expected_files, "no extra or changed original object artifact or mode")
    allowed_inputs = {str(run / "inputs" / BOUND_OBSERVER): identity(saved[BOUND_OBSERVER]),
                      str(ROOT / COMPILE_CATALOG): FIXED_INPUTS[COMPILE_CATALOG],
                      str(run / "inputs" / ACTUAL_BINDING["qualifications"]["path"]):
                          identity(qualifications_raw)}
    for row in exact_json(saved[COMPILE_CATALOG])["fixed_files"]:
        allowed_inputs[str(ROOT / row["path"])] = exact_id(row)
    for name, data in model_files.items():
        allowed_inputs[str(run / "evidence/source-model" / name)] = identity(data)
    allowed_inputs[str(run / "evidence/saved-review/report.json")] = identity(review_raw)
    for name, row in restored_files.items():
        allowed_inputs[str(run / "toolchains" / name)] = exact_id(row)
    need(len(allowed_inputs) == 111 and result["inputs"] == allowed_inputs,
         "all 111 original observer input paths are within the explicit frozen roots")
    for path, wanted in allowed_inputs.items():
        need(identity(read(Path(path))) == wanted, "complete original observer input finally reread")
    need(state["original_toolchain_root"] == str(run / "toolchains/ordinary")
         and state["original_toolchain_files"] == {
             name[9:]: exact_id(row) for name, row in restored_files.items() if name.startswith("ordinary/")},
         "same complete 43-file original toolchain inventory")
    summary = exact_json(read(run / "invocations/objects.stdout"))
    need(summary == {"status": "PASS", "actual_original_compiler_calls": 2, "object": identity(obj),
                     "linker_calls": 0, "VM_compiler_calls": 0, "native_subject_entries": 0,
                     "source_model_entries": 0}, "original compiler observer summary matches raw receipt")
    need(read(root / "report.json") == raw and inventory(root) == files,
         "complete original output and receipt finally unchanged")
    return raw, files, {"original_observer_report": identity(raw),
                        "original_object": identity(obj), "original_text": layout["text"],
                        "original_metadata": layout["metadata"], "actual_original_compiler_calls": 2,
                        "two_complete_original_outputs_identical": True,
                        "original_toolchain_files_reread": 43, "original_artifact_files": 74,
                        "all_111_original_input_identities_reread": True}

def raw_run_inventory(run):
    """Aggregate the five fixed raw roots; each uses the unchanged <=96 gate."""
    limits = {"inputs": 78, "evidence": 25, "toolchains": 49, "objects": 74, "invocations": 8}
    need(run.is_dir() and not run.is_symlink(), "regular raw run root")
    need({p.name for p in run.iterdir()} <= set(limits) | {"report.json"},
         "only the five explicit raw groups and optional parent receipt")
    result, total = {}, 0
    for name, limit in limits.items():
        root = run / name
        if not root.exists():
            continue
        rows = inventory(root)
        need(len(rows) <= limit, "fixed raw group count: " + name)
        for relative, row in rows.items():
            result[name + "/" + relative] = row
            total += row["bytes"]
    if (run / "report.json").exists():
        raw = read(run / "report.json")
        result["report.json"] = {**identity(raw), "mode": stat.S_IMODE((run / "report.json").stat().st_mode)}
        total += len(raw)
    need(len(result) <= 235 and total <= MAX_ARCHIVE_BYTES,
         "fixed combined logical-payload count and original aggregate byte limit")
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    # This must remain before any input restoration, output creation, project
    # helper load, byte archive processing or subprocess. Filling it requires a
    # new reviewed source revision; neither a CLI flag nor an environment bypass exists.
    need(TRANSPORT_MODE == "artifact-only-v1", "fixed separately reviewed transport contract")
    need(type(ACTUAL_BINDING) is dict,
         "PENDING: actual successful saved-data review and reviewed bound observer are not frozen")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:2] == (3, 12), "fixed Python3.12 execution family")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "fixed development branch and push event")
    saved, model_files, original_review_raw, qualifications_raw, qualification = source_inputs(ACTUAL_BINDING)
    temporary = Path(os.environ["RUNNER_TEMP"])
    need(temporary.is_absolute() and temporary.is_dir() and not temporary.is_symlink()
         and temporary.resolve(strict=True) == temporary, "original user-writable runner temporary root")
    output = args.output.absolute()
    need(output == temporary / "heptakernel-percpu-counter-read-original-compile"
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
        "qualification": qualification,
        "source_input_count": len(saved),
        "inputs": {name: identity(raw) for name, raw in sorted(saved.items())},
        "planned_original_compiler_calls": 2, "actual_original_compiler_calls": None,
        "raw_original_observer_result_verified": False,
        "author_processes": 0, "bootstrap_processes": 0, "VM_compiler_processes": 0,
        "linker_processes": 0, "HIA_parser_or_model_processes": 0,
        "saved_numeric_reviewer_processes": 0, "native_subject_entries": 0,
        "provider_entries": 0, "library_loads": 0, "native_prelink_entries": 0,
        "guest_entries": 0, "runtime_activation": False, "genuine_accounting_observed": False,
        "live_CPU_or_lock_authority_authenticated": False,
        "live_SMP_or_atomicity_qualified": False,
        "actual_percpu_or_vm_committed_as_publication": False,
        "actual_READ_ONCE_or_atomic_read_qualified": False,
        "actual_count_producer_authenticated": False,
        "actual_configuration_authenticated": False,
        "actual_caller_export_selection_qualified": False,
        "live_lock_IRQ_migration_qualified": False, "actual_counter_update": False,
        "candidate_stack_bounds_measured": False, "full_linux_acceptance": "HOLD",
        "original_source_profile_allowlist_or_compiler_modified": False,
        "runtime_source_patching_performed": False,
        "original_JSON_or_trace_bytes_reserialized": False,
        "new_numeric_review_or_HIA_interpreter_in_collector": False,
        "transport_mode": TRANSPORT_MODE,
        "status_scope": "original-compiler-checks-and-local-byte-readback-before-transport",
        "remote_artifact_custody_complete": False,
        "successful_upload_and_external_full_readback_required": True,
    }
    phase_raw, restored_raw, object_raw = {}, None, None
    restored_files, object_files, expected_artifacts = None, None, None
    transport_created = False
    evidence_files = {"source-model/" + name: raw for name, raw in model_files.items()}
    evidence_files["saved-review/report.json"] = original_review_raw
    try:
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        need(len(evidence_files) == 25, "twenty-four complete model files and one original independent review")
        for name, raw in evidence_files.items():
            save(run / "evidence" / name, raw)
        report["restored_evidence_files"] = {
            name: {**identity(raw), "mode": 0o600} for name, raw in evidence_files.items()}
        need(inventory(run / "evidence") == report["restored_evidence_files"],
             "whole original qualification evidence restored as mode0600 bytes")
        phase_raw.update(run_phase("restore", run, saved, report))
        restored_raw, restored_files = verify_restored(run, saved)
        report["original_restoration_report"] = identity(restored_raw)
        report["original_restoration_artifacts"] = restored_files
        phase_raw.update(run_phase("objects", run, saved, report))
        object_raw, object_files, checked = verify_objects(
            run, saved, model_files, original_review_raw, qualifications_raw, restored_raw, restored_files)
        report.update(checked)
        report["raw_original_observer_result_verified"] = True
        report["original_object_artifacts"] = object_files
        need(set(report["phases"]) == {"restore", "objects"}
             and all(row["spawn_attempts"] == row["process_starts"] == 1
                     and row["command"]["exit_code"] == 0 for row in report["phases"].values()),
             "exactly one bytes-restorer child and one bound-observer child, without retries")
        need(inventory(run / "toolchains") == restored_files
             and inventory(run / "objects") == object_files
             and inventory(run / "evidence") == report["restored_evidence_files"],
             "all three sibling data/compiled-output roots retain their original bytes and modes")
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "complete original source/custody input and saved copy finally reread")
        for name, raw in evidence_files.items():
            need(read(run / "evidence" / name) == raw, "complete raw evidence copy finally reread")
        for name, raw in phase_raw.items():
            need(read(run / "invocations" / name) == raw, "whole original outer invocation observation")
        expected_artifacts = {
            "inputs/" + name: {**identity(raw), "mode": 0o600} for name, raw in saved.items()}
        expected_artifacts.update({
            "evidence/" + name: {**identity(raw), "mode": 0o600} for name, raw in evidence_files.items()})
        expected_artifacts.update({"toolchains/" + name: row for name, row in restored_files.items()})
        expected_artifacts.update({"objects/" + name: row for name, row in object_files.items()})
        expected_artifacts.update({
            "invocations/" + name: {**identity(raw), "mode": 0o600} for name, raw in phase_raw.items()})
        need(len(phase_raw) == 8 and len(expected_artifacts) == 234
             and raw_run_inventory(run) == expected_artifacts,
             "78 input +25 evidence +49 restored +74 object +8 invocation originals, all exact")
        report.update(status="LOCAL_COMPILER_CHECKS_PASS", all_source_evidence_and_artifact_bytes_reread=True,
                      complete_original_compiler_stdout_pair_preserved=True,
                      only_original_compiler_copy_mode_0500=True,
                      all_restored_toolchain_files_remain_mode_0600=True,
                      exactly_two_original_compiler_invocations_verified=True,
                      original_reports_preserved_without_reserialization=True,
                      artifacts_excluding_ci_report=expected_artifacts)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified compiler CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup)
        # An incomplete observer run does not establish a compiler-call count.
        # Preserve each raw child receipt, including a child's historical PASS,
        # without changing or promoting it to success of this collector.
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
            report["partial_artifact_inventory"] = raw_run_inventory(run)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__,
                                                "message": str(secondary)}
    try:
        # All raw groups retain their actual files. Only the evidence envelope
        # is layered: the 78 input,49 toolchain,74 object,24 model members each
        # pass the original <=96 inventory/archive gate. Their four complete
        # gzip/manifest pairs join nine other original files plus the parent,
        # producing 18 outer members without any archive-limit expansion.
        original_baseline = raw_run_inventory(run)
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need(expected_artifacts is not None and original_baseline == expected_artifacts,
                 "previously verified 234 original payload identities before packet layout")
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        packet_baseline = {}
        for name, row in original_baseline.items():
            direct = (name.startswith("invocations/")
                      or name == "evidence/saved-review/report.json")
            if direct:
                raw = read(run / name)
                need(identity(raw) == exact_id(row) and row["mode"] == 0o600,
                     "direct original envelope member equals its initial identity/mode")
                save(packet / name, raw)
                packet_baseline[name] = dict(row)
        groups = (("sources", "inputs", 78), ("toolchains", "toolchains", 49),
                  ("objects", "objects", 74), ("source-model", "evidence/source-model", 24))
        nested = {}
        for label, source_prefix, wanted_count in groups:
            group_root = run / source_prefix
            if not group_root.exists():
                continue
            prefix = source_prefix + "/"
            group_baseline = {name[len(prefix):]: row for name, row in original_baseline.items()
                              if name.startswith(prefix)}
            need(inventory(group_root) == group_baseline and len(group_baseline) <= wanted_count,
                 "original fixed nested-group baseline before archiving")
            if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
                need(len(group_baseline) == wanted_count, "complete successful nested-group count")
            compressed, group_manifest, group_manifest_raw = archive(group_root, packet / label)
            need(group_manifest["members"] == group_baseline
                 and inventory(group_root) == group_baseline,
                 "every nested original member reread against the same pre-archive baseline")
            packet_baseline[label + "/evidence.tar.gz"] = {**identity(compressed), "mode": 0o600}
            packet_baseline[label + "/archive-manifest.json"] = {
                **identity(group_manifest_raw), "mode": 0o600}
            nested[label] = {"source_prefix": source_prefix, "regular_members": len(group_baseline),
                             "archive": identity(compressed), "manifest": identity(group_manifest_raw),
                             "all_original_payloads_full_byte_readback": True}
        need(raw_run_inventory(run) == original_baseline
             and inventory(packet) == packet_baseline,
             "all original raw payloads and constructed packet files remain unchanged")
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need(len(original_baseline) == 234 and len(packet_baseline) == 17
                 and set(nested) == {"sources", "toolchains", "objects", "source-model"},
                 "fixed complete layering without increasing the original 96-member limit")
        report["archive_layout"] = "four-complete-data-archives-outer18-v1"
        report["original_archive_limits_unchanged"] = {
            "maximum_regular_members_per_archive": 96, "maximum_member_bytes": MAX_MEMBER_BYTES,
            "maximum_archive_bytes": MAX_ARCHIVE_BYTES, "maximum_log_base64_characters": MAX_LOG_BASE64_CHARS}
        report["nested_data_archives"] = nested
        report["original_logical_payload_files_including_parent"] = len(original_baseline) + 1
        report["outer_archive_regular_members"] = len(packet_baseline) + 1
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        save(packet / "report.json", receipt_raw)
        packet_baseline["report.json"] = {**identity(receipt_raw), "mode": 0o600}
        original_final_baseline = {**original_baseline,
                                   "report.json": {**identity(receipt_raw), "mode": 0o600}}
        need(raw_run_inventory(run) == original_final_baseline and inventory(packet) == packet_baseline,
             "same original parent receipt closes both raw and layered inventories")
        packed, manifest, manifest_raw = archive(packet, output)
        need(manifest["members"] == packet_baseline,
             "outer archive complete bytes/modes equal its pre-archive baseline")
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need(len(packet_baseline) == 18 and len(original_final_baseline) == 235,
                 "18 outer members recover exactly 235 original logical payloads")
        # The complete gzip is mandatory artifact data. Only this explicitly
        # declared small-original set and its external descriptor go to logs.
        named = [("archive-manifest.json", manifest_raw), ("run/report.json", receipt_raw)]
        original_object_report = run / "objects/report.json"
        if original_object_report.exists():
            retained_raw = read(original_object_report)
            if object_raw is not None:
                need(retained_raw == object_raw, "whole original observer report before log export")
            named.append(("run/objects/report.json", retained_raw))
        original_restoration_report = run / "toolchains/report.json"
        if original_restoration_report.exists():
            retained_restore_raw = read(original_restoration_report)
            if restored_raw is not None:
                need(retained_restore_raw == restored_raw, "whole original restorer report before log export")
            named.append(("run/toolchains/report.json", retained_restore_raw))
        if report["status"] == "LOCAL_COMPILER_CHECKS_PASS":
            need([name for name, raw in named] == [
                "archive-manifest.json", "run/report.json",
                "run/objects/report.json", "run/toolchains/report.json"],
                "four complete small original files; full gzip is not a log export")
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
            "logged_original_files": {name: identity(raw) for name, raw in named},
            "logged_descriptor_name": "transport.json",
            "descriptor_self_hash_included": False,
            "descriptor_is_outside_the_archive_it_binds": True,
            "full_archive_in_log": False, "full_archive_required_in_artifact": True,
            "artifact_upload_required": True, "remote_custody_complete": False,
            "artifact_id": None, "artifact_ZIP_digest": None,
            "successful_upload_and_external_full_readback_required": True,
            "observation_stage": "complete-local-archive-before-bounded-log-export",
            "successful_run_and_final_summary_required_for_local_prepared_state": True,
            "original_total_log_base64_cap": MAX_LOG_BASE64_CHARS,
            "full_linux_acceptance": "HOLD"}
        transport_raw = serialized(transport)
        save(output / "transport.json", transport_raw)
        transport_created = True
        named.append(("transport.json", transport_raw))
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw
             and read(output / "transport.json") == transport_raw,
             "all original archive, selected exports and external descriptor finally reread")
        need(inventory(packet) == manifest["members"]
             and raw_run_inventory(run) == original_final_baseline,
             "all original logical payloads and layered members stable through export")
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last complete source and original evidence input reread")
        print(json.dumps({
            "status": transport["status"], "local_observation_status": report["status"],
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "artifact_upload_and_external_full_readback_required": True,
            "transport": identity(transport_raw),
            "report": identity(receipt_raw), "archive": identity(packed),
            "outer_archive_regular_members": len(manifest["members"]),
            "original_logical_payload_files": len(original_final_baseline),
            "actual_original_compiler_calls": report["actual_original_compiler_calls"],
            "raw_original_observer_result_verified": report["raw_original_observer_result_verified"],
            "original_observer_report": report.get("original_observer_report"),
            "original_object": report.get("original_object"), "native_subject_entries": 0,
            "HIA_parser_or_model_processes": 0, "linker_processes": 0}, sort_keys=True), flush=True)
        return 0 if report["status"] == "LOCAL_COMPILER_CHECKS_PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified local compiler receipt after incomplete final export")
        transport_cleanup = (remove_created(output / "transport.json", error,
                            "remove our unverified transport descriptor") if transport_created else None)
        failure = {
            "schema": "heptakernel.linux-percpu-counter-read-artifact-only-compile-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup, "transport_cleanup_error": transport_cleanup,
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "full_archive_required_in_artifact": True,
            "successful_upload_and_external_full_readback_required": True,
            "phases": report["phases"],
            "actual_original_compiler_calls": report["actual_original_compiler_calls"],
            "original_child_reports_are_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "native_subject_entries": 0, "HIA_parser_or_model_processes": 0,
            "VM_compiler_processes": 0, "linker_processes": 0}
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
