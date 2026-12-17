#!/usr/bin/env python3
"""Read three frozen saved anon-outline shards as ordinary data only.

SOURCE DRAFT: ACTUAL_PINS and CI_BINDING remain None. A completed candidate
will refuse before reading evidence, loading mathematical fixture definitions
or creating outputs while either descriptor is unbound.
The old single-run reviewer/main is not loaded or invoked. Its selected pure
numeric/data functions are retained below as exact source text.
No HIA parser, Machine, original model driver main, compiler, linker,
library, provider or guest is called. Only the previously reviewed pure
mathematical fixture/enumerator definitions may run after the evidence gate.
"""
from __future__ import annotations
import argparse
import ast
import base64
import builtins
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import random
import re
import stat
import struct
import sys
import tarfile
import zlib

ACTUAL_PINS = json.loads(r'''{
  "api_files": {
    "api-artifacts.json": {
      "bytes": 2299,
      "git_blob": "d6b5da9ba4c0353219237fac6f65a128a5159fa1",
      "sha256": "cb361d99be03fa6a6f2bc63dc634b57b403f77ed583d3a7371b6c2d7284ad428"
    },
    "api-jobs.json": {
      "bytes": 8894,
      "git_blob": "e53fe38363b89483e6fcc27656822908b2957b12",
      "sha256": "93d8950c01dd2b7bad30099c2c39eaf1ab9b0ae7fb5377a44f927f2e62797f9c"
    },
    "api-run.json": {
      "bytes": 13835,
      "git_blob": "c1d9c85a8de29022248eb42e18a54ac17273c36f",
      "sha256": "30657549a2621ce333edeab682376f405a6bd24459c79deb0c7d1a7657bfbbcc"
    }
  },
  "run_attempt": 1,
  "run_id": 49991223594,
  "schema": "heptakernel.anon-map-outlined-shards-actual-pins.v1",
  "shards": [
    {
      "CI_report": {
        "bytes": 29977,
        "git_blob": "69458d55930400c79ab9c32f516f82c5105913d8",
        "sha256": "2f418dd55a7a6dc6c68ae37645561a8047cac0f509c06f11c38dbd9d4156cb1f"
      },
      "archive": {
        "bytes": 2195318,
        "git_blob": "53f420946d8d897bfabaea857da502e507798e04",
        "sha256": "894a831b0b71813ef7cd3438320f8ca717dc7d134f4558a4da240d9e95fda8b0"
      },
      "artifact": {
        "digest": "sha256:3ef2594104e90b89031e38a9ecd85c1890c20fce0e49806f65f12bbde0fc58d2",
        "id": 17088828328,
        "name": "anon-map-outlined-source-model-shard-0",
        "size_in_bytes": 4418738
      },
      "files": {
        "archive-manifest.json": {
          "bytes": 14505,
          "git_blob": "3365f6d9ef60b8a92a6f3df08ab603d2bad696e0",
          "sha256": "8dc962eb37886f8bfccdb81b75357526180a94ba8619ef2303e822364fffc318"
        },
        "evidence.tar.gz.b64": {
          "bytes": 2927093,
          "git_blob": "5c9d72d6c36b9fe46dbb85201281aa166ee81290",
          "sha256": "f30e635cc1aeb5cda0397aa10654ca16393b564d80160bdf7d97d9ce0ae057d6"
        },
        "job.log": {
          "bytes": 3143639,
          "git_blob": "8e54904f7b22ded2bfff8514cf2ecdf76c3923b2",
          "sha256": "7bff6ed9c94cc964c83159aeb324dad57c1b8d881586ed2128a3d35f518145b7"
        }
      },
      "job_id": 154095086063,
      "job_name": "ordinary-source-model-shard (0)",
      "members": {
        "driver.stderr": {
          "bytes": 0,
          "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
          "mode": 384,
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "driver.stdout": {
          "bytes": 4614,
          "git_blob": "7d2721d67254078dfdb101adeaccf39555e48204",
          "mode": 384,
          "sha256": "d37ad9f5503b7b0587d17bfc507d353c298c63ec829b938df3911382546c28cc"
        },
        "inputs/.github/workflows/anon-map-outlined-source-model-shards.yml": {
          "bytes": 5108,
          "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8",
          "mode": 384,
          "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-abi.json": {
          "bytes": 5479,
          "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7",
          "mode": 384,
          "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-model-plan.json": {
          "bytes": 3855,
          "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192",
          "mode": 384,
          "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-source-proof.json": {
          "bytes": 6381,
          "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b",
          "mode": 384,
          "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd"
        },
        "inputs/docs/disk-init-anon-map-outlined.md": {
          "bytes": 6328,
          "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053",
          "mode": 384,
          "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589"
        },
        "inputs/src/disk_init_anon_map_outlined.hepta": {
          "bytes": 72419,
          "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
          "mode": 384,
          "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4"
        },
        "inputs/tools/author_disk_init_anon_map_outlined.py": {
          "bytes": 11148,
          "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3",
          "mode": 384,
          "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_shard_ci.py": {
          "bytes": 40899,
          "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15",
          "mode": 384,
          "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_source.py": {
          "bytes": 56419,
          "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
          "mode": 384,
          "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_source_shard.py": {
          "bytes": 63974,
          "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd",
          "mode": 384,
          "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57"
        },
        "inputs/validation/anon-map-outlined-source-8180/delivery-manifest.json": {
          "bytes": 7619,
          "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
          "mode": 384,
          "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
          "bytes": 2823,
          "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
          "mode": 384,
          "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
          "bytes": 5667,
          "git_blob": "7e36f80594a843249aa91c66693684a266c5a150",
          "mode": 384,
          "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
          "bytes": 12791,
          "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477",
          "mode": 384,
          "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
          "bytes": 70222,
          "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce",
          "mode": 384,
          "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
          "bytes": 70151,
          "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4",
          "mode": 384,
          "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
          "bytes": 13899,
          "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77",
          "mode": 384,
          "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
          "bytes": 27033,
          "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6",
          "mode": 384,
          "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
          "bytes": 44786,
          "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
          "mode": 384,
          "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
          "bytes": 86483,
          "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
          "mode": 384,
          "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
        },
        "inputs/validation/anon-map-outlined-source-8180/structural-mapping.json": {
          "bytes": 29022,
          "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f",
          "mode": 384,
          "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9"
        },
        "inputs/validation/anon-map-outlined-source-8180/text-readback.json": {
          "bytes": 705,
          "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7",
          "mode": 384,
          "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618"
        },
        "inputs/validation/anon-map-outlined-source-shards-8180/independent-review.json": {
          "bytes": 9759,
          "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69",
          "mode": 384,
          "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4"
        },
        "invocation-result.json": {
          "bytes": 1195,
          "git_blob": "ce823683c0433410bca43f491d2fed7b4e807d19",
          "mode": 384,
          "sha256": "2cc06e69b32975c17ca37e17e682b695e118cbeefa4b376378fb3f7d731fd243"
        },
        "invocation-start.json": {
          "bytes": 940,
          "git_blob": "705038b76db3ee1fbc831a446762bb10cbf2bdd7",
          "mode": 384,
          "sha256": "89722286540fa16189de99d1fd638a1e7cf244ace5ee01422894afc421955312"
        },
        "model/cases.jsonl.gz": {
          "bytes": 2947174,
          "git_blob": "d1f15f50bc07714e164c5d000f197d703a00f8e7",
          "mode": 420,
          "sha256": "42beed6f1b74ee577bf227572b75245d6d2aa327bf31fb1e0f889ad9a4f4562e"
        },
        "model/fixture-inventory.json": {
          "bytes": 3288110,
          "git_blob": "6979f7da4f67684b2eec7581e171c96e11fc4ee9",
          "mode": 420,
          "sha256": "4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e"
        },
        "model/fixture-selection.json": {
          "bytes": 5547,
          "git_blob": "1026192eeab32139d9ae52e286feb80ebccb5cd9",
          "mode": 420,
          "sha256": "8f6378aea4c348376ab7c7dddb492e353b7ad8ed4b6fd6e8797f006e0adce42d"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-abi.json": {
          "bytes": 5479,
          "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7",
          "mode": 420,
          "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-model-plan.json": {
          "bytes": 3855,
          "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192",
          "mode": 420,
          "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-source-proof.json": {
          "bytes": 6381,
          "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b",
          "mode": 420,
          "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd"
        },
        "model/inputs/docs/disk-init-anon-map-outlined.md": {
          "bytes": 6328,
          "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053",
          "mode": 420,
          "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589"
        },
        "model/inputs/src/disk_init_anon_map_outlined.hepta": {
          "bytes": 72419,
          "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
          "mode": 420,
          "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4"
        },
        "model/inputs/tools/author_disk_init_anon_map_outlined.py": {
          "bytes": 11148,
          "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3",
          "mode": 420,
          "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8"
        },
        "model/inputs/tools/check_disk_init_anon_map_outlined_source.py": {
          "bytes": 56419,
          "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
          "mode": 420,
          "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497"
        },
        "model/inputs/tools/check_disk_init_anon_map_outlined_source_shard.py": {
          "bytes": 63974,
          "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd",
          "mode": 420,
          "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/delivery-manifest.json": {
          "bytes": 7619,
          "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
          "mode": 420,
          "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
          "bytes": 2823,
          "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
          "mode": 420,
          "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
          "bytes": 5667,
          "git_blob": "7e36f80594a843249aa91c66693684a266c5a150",
          "mode": 420,
          "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
          "bytes": 12791,
          "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477",
          "mode": 420,
          "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
          "bytes": 70222,
          "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce",
          "mode": 420,
          "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
          "bytes": 70151,
          "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4",
          "mode": 420,
          "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
          "bytes": 13899,
          "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77",
          "mode": 420,
          "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
          "bytes": 27033,
          "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6",
          "mode": 420,
          "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
          "bytes": 44786,
          "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
          "mode": 420,
          "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
          "bytes": 86483,
          "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
          "mode": 420,
          "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/structural-mapping.json": {
          "bytes": 29022,
          "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f",
          "mode": 420,
          "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/text-readback.json": {
          "bytes": 705,
          "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7",
          "mode": 420,
          "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618"
        },
        "model/report.json": {
          "bytes": 16801,
          "git_blob": "637d0baca4084e332b212df0f3c3de7f39188f28",
          "mode": 420,
          "sha256": "bc77fff35df2d7d977fcd2feb85082db002d3f2463160cdd2f7d140402438405"
        },
        "model/shard-selection.json": {
          "bytes": 12976,
          "git_blob": "c3163fb7bea7954d6f343f51e3add5fe447962e5",
          "mode": 420,
          "sha256": "e51af702047c642a8485eb7356ddc65a8115965008b3a5327a04b5b741cacb22"
        },
        "report.json": {
          "bytes": 29977,
          "git_blob": "69458d55930400c79ab9c32f516f82c5105913d8",
          "mode": 384,
          "sha256": "2f418dd55a7a6dc6c68ae37645561a8047cac0f509c06f11c38dbd9d4156cb1f"
        }
      },
      "model_report": {
        "bytes": 16801,
        "git_blob": "637d0baca4084e332b212df0f3c3de7f39188f28",
        "sha256": "bc77fff35df2d7d977fcd2feb85082db002d3f2463160cdd2f7d140402438405"
      },
      "shard_index": 0
    },
    {
      "CI_report": {
        "bytes": 29977,
        "git_blob": "a30a016d22e742507c35879b00cbdd50a9834e5c",
        "sha256": "63e60c54128df0fb9fb150b035e4fe85542d39a21e5cdc4b0d0a4361ff71df01"
      },
      "archive": {
        "bytes": 2197843,
        "git_blob": "af88bddedccccf4c4e6fb89490fa79a31ba75423",
        "sha256": "3c749f4e8eba739657b99148b0ed9859887020c6cdfb83a48030343be1c190c7"
      },
      "artifact": {
        "digest": "sha256:c9ddf24b27b7d1b024f41f0d68c64a02f3ca8a2e1139dbf6e3fc4058c9bfa46f",
        "id": 17088513613,
        "name": "anon-map-outlined-source-model-shard-1",
        "size_in_bytes": 4427482
      },
      "files": {
        "archive-manifest.json": {
          "bytes": 14505,
          "git_blob": "5fc4cac811a2b656477a29034e26226b84c0271c",
          "sha256": "df3ab6e64feacf6140121a10b7a9249a3d41d08564d1cac1124e6086f8f952d2"
        },
        "evidence.tar.gz.b64": {
          "bytes": 2930461,
          "git_blob": "8a2db0fe31fd31859ed0c786e3b5593bddbce8f1",
          "sha256": "1cbab1df597db4c167500b487041579d7c1f722248179d8c23df8fada8d16ea0"
        },
        "job.log": {
          "bytes": 3146512,
          "git_blob": "6d7283238770f6e88e830f16df2a4b177b58a463",
          "sha256": "daa09a6d36d52b7901011b8172e38b3ddb838848389a0032294b7bbbfc08258d"
        }
      },
      "job_id": 154095086369,
      "job_name": "ordinary-source-model-shard (1)",
      "members": {
        "driver.stderr": {
          "bytes": 0,
          "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
          "mode": 384,
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "driver.stdout": {
          "bytes": 4617,
          "git_blob": "9b459e68be9299abb8ed76b01208da2261577600",
          "mode": 384,
          "sha256": "8936c04a5c0ebc7d3797163a379c9a8ceef10bbf1443837816266ddfaee2cb32"
        },
        "inputs/.github/workflows/anon-map-outlined-source-model-shards.yml": {
          "bytes": 5108,
          "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8",
          "mode": 384,
          "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-abi.json": {
          "bytes": 5479,
          "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7",
          "mode": 384,
          "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-model-plan.json": {
          "bytes": 3855,
          "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192",
          "mode": 384,
          "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-source-proof.json": {
          "bytes": 6381,
          "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b",
          "mode": 384,
          "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd"
        },
        "inputs/docs/disk-init-anon-map-outlined.md": {
          "bytes": 6328,
          "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053",
          "mode": 384,
          "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589"
        },
        "inputs/src/disk_init_anon_map_outlined.hepta": {
          "bytes": 72419,
          "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
          "mode": 384,
          "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4"
        },
        "inputs/tools/author_disk_init_anon_map_outlined.py": {
          "bytes": 11148,
          "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3",
          "mode": 384,
          "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_shard_ci.py": {
          "bytes": 40899,
          "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15",
          "mode": 384,
          "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_source.py": {
          "bytes": 56419,
          "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
          "mode": 384,
          "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_source_shard.py": {
          "bytes": 63974,
          "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd",
          "mode": 384,
          "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57"
        },
        "inputs/validation/anon-map-outlined-source-8180/delivery-manifest.json": {
          "bytes": 7619,
          "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
          "mode": 384,
          "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
          "bytes": 2823,
          "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
          "mode": 384,
          "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
          "bytes": 5667,
          "git_blob": "7e36f80594a843249aa91c66693684a266c5a150",
          "mode": 384,
          "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
          "bytes": 12791,
          "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477",
          "mode": 384,
          "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
          "bytes": 70222,
          "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce",
          "mode": 384,
          "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
          "bytes": 70151,
          "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4",
          "mode": 384,
          "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
          "bytes": 13899,
          "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77",
          "mode": 384,
          "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
          "bytes": 27033,
          "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6",
          "mode": 384,
          "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
          "bytes": 44786,
          "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
          "mode": 384,
          "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
          "bytes": 86483,
          "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
          "mode": 384,
          "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
        },
        "inputs/validation/anon-map-outlined-source-8180/structural-mapping.json": {
          "bytes": 29022,
          "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f",
          "mode": 384,
          "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9"
        },
        "inputs/validation/anon-map-outlined-source-8180/text-readback.json": {
          "bytes": 705,
          "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7",
          "mode": 384,
          "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618"
        },
        "inputs/validation/anon-map-outlined-source-shards-8180/independent-review.json": {
          "bytes": 9759,
          "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69",
          "mode": 384,
          "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4"
        },
        "invocation-result.json": {
          "bytes": 1195,
          "git_blob": "096049d2056e960a252f6c14cbf2e0af896a3778",
          "mode": 384,
          "sha256": "fe6b1921a81db4dc0d606dba2d6ffc0658c5725f3e698cea00fab0d7a986c920"
        },
        "invocation-start.json": {
          "bytes": 940,
          "git_blob": "d5fe4a459a45cb57697ab31f4eb515df46b7c82d",
          "mode": 384,
          "sha256": "b02ea34232453c7e8e626a7838e6dc2bbbbf0f890c41bbcef8faec2c9109f571"
        },
        "model/cases.jsonl.gz": {
          "bytes": 2876151,
          "git_blob": "e33899e6ad66465370b1637b63346f5a2711ac6e",
          "mode": 420,
          "sha256": "2d1a8f46af9a066934259ef8e2bf5f799cda6d53451c8cf5bc5862f073e43b5a"
        },
        "model/fixture-inventory.json": {
          "bytes": 3288110,
          "git_blob": "6979f7da4f67684b2eec7581e171c96e11fc4ee9",
          "mode": 420,
          "sha256": "4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e"
        },
        "model/fixture-selection.json": {
          "bytes": 5547,
          "git_blob": "1026192eeab32139d9ae52e286feb80ebccb5cd9",
          "mode": 420,
          "sha256": "8f6378aea4c348376ab7c7dddb492e353b7ad8ed4b6fd6e8797f006e0adce42d"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-abi.json": {
          "bytes": 5479,
          "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7",
          "mode": 420,
          "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-model-plan.json": {
          "bytes": 3855,
          "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192",
          "mode": 420,
          "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-source-proof.json": {
          "bytes": 6381,
          "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b",
          "mode": 420,
          "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd"
        },
        "model/inputs/docs/disk-init-anon-map-outlined.md": {
          "bytes": 6328,
          "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053",
          "mode": 420,
          "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589"
        },
        "model/inputs/src/disk_init_anon_map_outlined.hepta": {
          "bytes": 72419,
          "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
          "mode": 420,
          "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4"
        },
        "model/inputs/tools/author_disk_init_anon_map_outlined.py": {
          "bytes": 11148,
          "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3",
          "mode": 420,
          "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8"
        },
        "model/inputs/tools/check_disk_init_anon_map_outlined_source.py": {
          "bytes": 56419,
          "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
          "mode": 420,
          "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497"
        },
        "model/inputs/tools/check_disk_init_anon_map_outlined_source_shard.py": {
          "bytes": 63974,
          "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd",
          "mode": 420,
          "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/delivery-manifest.json": {
          "bytes": 7619,
          "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
          "mode": 420,
          "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
          "bytes": 2823,
          "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
          "mode": 420,
          "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
          "bytes": 5667,
          "git_blob": "7e36f80594a843249aa91c66693684a266c5a150",
          "mode": 420,
          "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
          "bytes": 12791,
          "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477",
          "mode": 420,
          "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
          "bytes": 70222,
          "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce",
          "mode": 420,
          "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
          "bytes": 70151,
          "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4",
          "mode": 420,
          "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
          "bytes": 13899,
          "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77",
          "mode": 420,
          "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
          "bytes": 27033,
          "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6",
          "mode": 420,
          "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
          "bytes": 44786,
          "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
          "mode": 420,
          "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
          "bytes": 86483,
          "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
          "mode": 420,
          "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/structural-mapping.json": {
          "bytes": 29022,
          "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f",
          "mode": 420,
          "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/text-readback.json": {
          "bytes": 705,
          "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7",
          "mode": 420,
          "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618"
        },
        "model/report.json": {
          "bytes": 16793,
          "git_blob": "696a4c7b9d76d6666d7b116b4c3df8e6d879080e",
          "mode": 420,
          "sha256": "b4c728e48bcdd3d923dda58a32f57cabb9dd9362054c0f540f00bcdfd409b8c2"
        },
        "model/shard-selection.json": {
          "bytes": 12743,
          "git_blob": "96ece46fcfb4c112b9899d999df73934f1413b12",
          "mode": 420,
          "sha256": "ab89198d797b8b73030631b65e33db9afd7a51debf98834049a1990e6922a848"
        },
        "report.json": {
          "bytes": 29977,
          "git_blob": "a30a016d22e742507c35879b00cbdd50a9834e5c",
          "mode": 384,
          "sha256": "63e60c54128df0fb9fb150b035e4fe85542d39a21e5cdc4b0d0a4361ff71df01"
        }
      },
      "model_report": {
        "bytes": 16793,
        "git_blob": "696a4c7b9d76d6666d7b116b4c3df8e6d879080e",
        "sha256": "b4c728e48bcdd3d923dda58a32f57cabb9dd9362054c0f540f00bcdfd409b8c2"
      },
      "shard_index": 1
    },
    {
      "CI_report": {
        "bytes": 29977,
        "git_blob": "2febc35befb25f1b9ddaa3cf8035ea4099ecbcce",
        "sha256": "2fd5216e886f3dc03ed93a2edd7217ef3005e1a6591186134206a8310872fefc"
      },
      "archive": {
        "bytes": 2059402,
        "git_blob": "4179e335dc1687973641db92bbb4b08eeab06865",
        "sha256": "7da72a5096e0f2935adac1bb14cb4aa34a87eba3a1e12cc0c5d7117249be9b3e"
      },
      "artifact": {
        "digest": "sha256:bbbc9f49ea0e4224ee477bf00e023214bc19c832843cdfee275f61bfbd683ab3",
        "id": 17090051040,
        "name": "anon-map-outlined-source-model-shard-2",
        "size_in_bytes": 4150619
      },
      "files": {
        "archive-manifest.json": {
          "bytes": 14505,
          "git_blob": "ffed60a5422fc875e552a448e7edae0cf572da2d",
          "sha256": "e1667b3b6ec5169aa909310a2f0948a5e413ba04d4b8aab37f063b5886278e38"
        },
        "evidence.tar.gz.b64": {
          "bytes": 2745873,
          "git_blob": "5d0cf671dced193c045f4882876f00b11237e48d",
          "sha256": "3e49c1c841e31af127c0eafbda6b5326e633dc91c34a4a4815b14a17a432b042"
        },
        "job.log": {
          "bytes": 2956614,
          "git_blob": "e4d6a8165ff14cf63bc2dee3fc0cbc52a936b8c9",
          "sha256": "23d83f1c6ace8c75ff59cc359181338b8ef5d70032b1510d2b6fe0473d8c1f81"
        }
      },
      "job_id": 154095086268,
      "job_name": "ordinary-source-model-shard (2)",
      "members": {
        "driver.stderr": {
          "bytes": 0,
          "git_blob": "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391",
          "mode": 384,
          "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        },
        "driver.stdout": {
          "bytes": 4617,
          "git_blob": "14b18ba19f0fed1793fc5c647ca7ac5ed0777d4a",
          "mode": 384,
          "sha256": "1231253ad33589e7703c3daa969cb306a02523f6cfebe028a2923695f0b09221"
        },
        "inputs/.github/workflows/anon-map-outlined-source-model-shards.yml": {
          "bytes": 5108,
          "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8",
          "mode": 384,
          "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-abi.json": {
          "bytes": 5479,
          "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7",
          "mode": 384,
          "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-model-plan.json": {
          "bytes": 3855,
          "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192",
          "mode": 384,
          "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8"
        },
        "inputs/compatibility/disk-init-anon-map-outlined-source-proof.json": {
          "bytes": 6381,
          "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b",
          "mode": 384,
          "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd"
        },
        "inputs/docs/disk-init-anon-map-outlined.md": {
          "bytes": 6328,
          "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053",
          "mode": 384,
          "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589"
        },
        "inputs/src/disk_init_anon_map_outlined.hepta": {
          "bytes": 72419,
          "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
          "mode": 384,
          "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4"
        },
        "inputs/tools/author_disk_init_anon_map_outlined.py": {
          "bytes": 11148,
          "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3",
          "mode": 384,
          "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_shard_ci.py": {
          "bytes": 40899,
          "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15",
          "mode": 384,
          "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_source.py": {
          "bytes": 56419,
          "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
          "mode": 384,
          "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497"
        },
        "inputs/tools/check_disk_init_anon_map_outlined_source_shard.py": {
          "bytes": 63974,
          "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd",
          "mode": 384,
          "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57"
        },
        "inputs/validation/anon-map-outlined-source-8180/delivery-manifest.json": {
          "bytes": 7619,
          "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
          "mode": 384,
          "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
          "bytes": 2823,
          "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
          "mode": 384,
          "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
          "bytes": 5667,
          "git_blob": "7e36f80594a843249aa91c66693684a266c5a150",
          "mode": 384,
          "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
          "bytes": 12791,
          "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477",
          "mode": 384,
          "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
          "bytes": 70222,
          "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce",
          "mode": 384,
          "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
          "bytes": 70151,
          "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4",
          "mode": 384,
          "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
          "bytes": 13899,
          "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77",
          "mode": 384,
          "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
          "bytes": 27033,
          "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6",
          "mode": 384,
          "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
          "bytes": 44786,
          "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
          "mode": 384,
          "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
        },
        "inputs/validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
          "bytes": 86483,
          "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
          "mode": 384,
          "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
        },
        "inputs/validation/anon-map-outlined-source-8180/structural-mapping.json": {
          "bytes": 29022,
          "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f",
          "mode": 384,
          "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9"
        },
        "inputs/validation/anon-map-outlined-source-8180/text-readback.json": {
          "bytes": 705,
          "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7",
          "mode": 384,
          "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618"
        },
        "inputs/validation/anon-map-outlined-source-shards-8180/independent-review.json": {
          "bytes": 9759,
          "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69",
          "mode": 384,
          "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4"
        },
        "invocation-result.json": {
          "bytes": 1195,
          "git_blob": "c8270f74687b565c670a46efee35ef216ada2463",
          "mode": 384,
          "sha256": "6e39f167e7618796a6678b746639aa479e55d0180b0c4f79f6be127b60e7e2be"
        },
        "invocation-start.json": {
          "bytes": 940,
          "git_blob": "868adc76d53379400e9ed245030b0bf960c3f443",
          "mode": 384,
          "sha256": "f7105c21429bd1f4f8e60d7667d79278a400598286cc7b8687ff86eaee53b7ec"
        },
        "model/cases.jsonl.gz": {
          "bytes": 2729244,
          "git_blob": "001480c8425cc3a000356e9c022b17e56b97443a",
          "mode": 420,
          "sha256": "6e4947a0f7a751f847f1a51abe2fcf066efec9477409ece48d1e85d07c02fff2"
        },
        "model/fixture-inventory.json": {
          "bytes": 3288110,
          "git_blob": "6979f7da4f67684b2eec7581e171c96e11fc4ee9",
          "mode": 420,
          "sha256": "4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e"
        },
        "model/fixture-selection.json": {
          "bytes": 5547,
          "git_blob": "1026192eeab32139d9ae52e286feb80ebccb5cd9",
          "mode": 420,
          "sha256": "8f6378aea4c348376ab7c7dddb492e353b7ad8ed4b6fd6e8797f006e0adce42d"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-abi.json": {
          "bytes": 5479,
          "git_blob": "239999dbd85b13e24a4335edd12068c17850f6c7",
          "mode": 420,
          "sha256": "082d5801273518ff1db71396e57ca167c483844f56c8ec3f7f6a6d8355488294"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-model-plan.json": {
          "bytes": 3855,
          "git_blob": "ba2fb7f624128505f5fc3f316ea641d781f42192",
          "mode": 420,
          "sha256": "ac0a14c0a694992afc6c05faaf9189f0fa61a9d80cdcb89aed8ac33d7f8b73e8"
        },
        "model/inputs/compatibility/disk-init-anon-map-outlined-source-proof.json": {
          "bytes": 6381,
          "git_blob": "69037c80ab91e91472850fedf6574d4a8180862b",
          "mode": 420,
          "sha256": "938085e8765b7c4d4ee105357c3c75cd42709dd3e368c579c64442c2410939bd"
        },
        "model/inputs/docs/disk-init-anon-map-outlined.md": {
          "bytes": 6328,
          "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053",
          "mode": 420,
          "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589"
        },
        "model/inputs/src/disk_init_anon_map_outlined.hepta": {
          "bytes": 72419,
          "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275",
          "mode": 420,
          "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4"
        },
        "model/inputs/tools/author_disk_init_anon_map_outlined.py": {
          "bytes": 11148,
          "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3",
          "mode": 420,
          "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8"
        },
        "model/inputs/tools/check_disk_init_anon_map_outlined_source.py": {
          "bytes": 56419,
          "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78",
          "mode": 420,
          "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497"
        },
        "model/inputs/tools/check_disk_init_anon_map_outlined_source_shard.py": {
          "bytes": 63974,
          "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd",
          "mode": 420,
          "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/delivery-manifest.json": {
          "bytes": 7619,
          "git_blob": "3a54f390eb1584719c3e176a8d01554921c2d7e6",
          "mode": 420,
          "sha256": "5c26c502230db573a57a88f5368c01e46c95263d6dd69b7d17624911fc3ef899"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json": {
          "bytes": 2823,
          "git_blob": "7e6827c207e0cb5755d9f49c5389c14a1163dc3e",
          "mode": 420,
          "sha256": "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json": {
          "bytes": 5667,
          "git_blob": "7e36f80594a843249aa91c66693684a266c5a150",
          "mode": 420,
          "sha256": "49fdaa4d9127ecd6b1cd66775c8f057c0d508b3018b16a41ee3e9bf5e8cac0ec"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md": {
          "bytes": 12791,
          "git_blob": "e0fe030d4f14e2e76b3cd7ae8660ecdb176df477",
          "mode": 420,
          "sha256": "5a16fa15408f59b306635dfaffce222e1246bcdc11850a1ced003f01bef10df5"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta": {
          "bytes": 70222,
          "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce",
          "mode": 420,
          "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta": {
          "bytes": 70151,
          "git_blob": "d340872a8cba3643b8170e87b9f63fe5e5eb1fb4",
          "mode": 420,
          "sha256": "022d32b549cd313c7a2ba42f9410f490d4bbe63c97fe91e8cf20b7d0b30c29a3"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py": {
          "bytes": 13899,
          "git_blob": "c0480e3f3bae95d5fda7b0bcc27c489774058e77",
          "mode": 420,
          "sha256": "35980efad6cf5ca612a18088d30d6feb96058bf4608db57af0509b6f885ea94d"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py": {
          "bytes": 27033,
          "git_blob": "8fb9d238776a1fb41c13445e990dffea1c3335b6",
          "mode": 420,
          "sha256": "483eb77deae36ebdbb8e9a952f8dbf6f3d068485cc7bba38cce8924aa3a60d6a"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py": {
          "bytes": 44786,
          "git_blob": "17640f77dd5ccaeb1a67042ca2006145cf1b286d",
          "mode": 420,
          "sha256": "df2cdf6458506121611255a6daba778ed9133f6cd042e26bc4b9ea1f42f4620b"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py": {
          "bytes": 86483,
          "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
          "mode": 420,
          "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/structural-mapping.json": {
          "bytes": 29022,
          "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f",
          "mode": 420,
          "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9"
        },
        "model/inputs/validation/anon-map-outlined-source-8180/text-readback.json": {
          "bytes": 705,
          "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7",
          "mode": 420,
          "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618"
        },
        "model/report.json": {
          "bytes": 16840,
          "git_blob": "e8e331d41680e476b0ea8ee3f93e41874f3731f9",
          "mode": 420,
          "sha256": "559956ec1e3525541aac147ff597703f47a700af417ce0d72d01239a6620099b"
        },
        "model/shard-selection.json": {
          "bytes": 13184,
          "git_blob": "43222690cce7678db2e867a75a3c6f3d72642e6c",
          "mode": 420,
          "sha256": "38bf206fda9b4e56e41a03271e439aa8b2ec8038f31ab403b55cd4b813664cdb"
        },
        "report.json": {
          "bytes": 29977,
          "git_blob": "2febc35befb25f1b9ddaa3cf8035ea4099ecbcce",
          "mode": 384,
          "sha256": "2fd5216e886f3dc03ed93a2edd7217ef3005e1a6591186134206a8310872fefc"
        }
      },
      "model_report": {
        "bytes": 16840,
        "git_blob": "e8e331d41680e476b0ea8ee3f93e41874f3731f9",
        "sha256": "559956ec1e3525541aac147ff597703f47a700af417ce0d72d01239a6620099b"
      },
      "shard_index": 2
    }
  ],
  "source_commit": "a37b3d9212d7636ba33743b268e106f88b6b9f50"
}''')
CI_BINDING = json.loads(r'''{
  "archive_schema": "heptakernel.anon-map-outlined-source-shard-ci-archive.v1",
  "model_output_relative_pattern": "build/anon-map-outlined-source-model-shard-{index}/run/model",
  "run_output_relative_pattern": "build/anon-map-outlined-source-model-shard-{index}/run",
  "runner": {
    "identity": {
      "bytes": 40899,
      "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15",
      "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726"
    },
    "path": "tools/check_disk_init_anon_map_outlined_shard_ci.py"
  },
  "schema": "heptakernel.anon-map-outlined-shards-CI-binding.v1",
  "source_review": {
    "identity": {
      "bytes": 9759,
      "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69",
      "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4"
    },
    "path": "validation/anon-map-outlined-source-shards-8180/independent-review.json"
  },
  "workflow": {
    "identity": {
      "bytes": 5108,
      "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8",
      "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c"
    },
    "path": ".github/workflows/anon-map-outlined-source-model-shards.yml"
  }
}''')
REPOSITORY = "TrillionniumFoundation/HeptaKernel"
BRANCH = "codex/hia-shared-vm-8180"
SELF_PATH = "tools/review_saved_anon_map_outlined_shards.py"
DRIVER = "tools/check_disk_init_anon_map_outlined_source.py"
SHARD_DRIVER = "tools/check_disk_init_anon_map_outlined_source_shard.py"
LEGACY_REVIEWER_PATH = "tools/review_saved_anon_map_outlined_model.py"
LEGACY_REVIEWER_ID = {
    "bytes": 59947,
    "sha256": "bd15910cff8242e891bf8fe2f47dca41f9dac7d7eb869a6f9456b77aae05b39a",
    "git_blob": "12e00f03ab37622f75d2eaaf389ea7d04c6009ba",
}
PREFIX = "validation/anon-map-outlined-source-8180/inputs/"
CORE = PREFIX + "tools/check_mm_policy_source_model.py"
FIXTURE = PREFIX + "tests/test_disk_init_anon_model.py"
OLD_SOURCE = PREFIX + "src/disk_init_anon_map.hepta"
NEW_SOURCE = "src/disk_init_anon_map_outlined.hepta"
EXPORT = "native_disk_init_anon_map"
CORE_GIT = "17640f77dd5ccaeb1a67042ca2006145cf1b286d"
FIXTURE_GIT = "8fb9d238776a1fb41c13445e990dffea1c3335b6"
OBSERVERS = {
    DRIVER: {"bytes": 56419, "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
             "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78"},
}
CONSTANTS = ("U64", "PAGE", "VA", "WINDOW", "LOW", "HIGH", "MAGIC", "NX",
             "SEED", "MAP_PHASE", "PROTECT_PHASE", "MAP_BITS", "PROTECT_BITS")
PURE_FUNCTIONS = ("words", "word", "book", "decode_book", "admit", "transition",
                  "map_model", "pattern", "admission_cases")
ENUMERATORS = ("projected_transition_cases", "additional_boundaries", "projected_histories")
LABELS = ("request", "reply", "state")
VARIANTS = ("original", "outlined")
GUARD = 32
EVENT = struct.Struct("<BBHBB")
MAX_CASES = 3000
MAX_EVENTS_PER_CALL = 250000
MAX_RAW_TRACE_BYTES = 1024 * 1024 * 1024
MAX_METADATA_BYTES = 32 * 1024 * 1024
FULL_PLAN_ID = {
    "bytes": 3288110,
    "sha256": "4d49df1f5c4f8fd5bab28a2cad1dc31b7ebe0b849d3fbbc5f65f05dee328b11e",
    "git_blob": "6979f7da4f67684b2eec7581e171c96e11fc4ee9"
}
MODEL_INPUTS = json.loads(r'''{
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
  "docs/disk-init-anon-map-outlined.md": {
    "bytes": 6328,
    "sha256": "c7361b4ada7d80b47dfde9968295c0985ecc8799d12582b71cf98f8ed0e2a589",
    "git_blob": "eb94b6873d8ed238d345a78db7d8fcd9859d1053"
  },
  "src/disk_init_anon_map_outlined.hepta": {
    "bytes": 72419,
    "sha256": "13324cb953febefc11ef860746ffc66f6173355187ee0f50839629ac808e13c4",
    "git_blob": "e2cf73ce9483e83217d7f3c8ba77aae2612fb275"
  },
  "tools/author_disk_init_anon_map_outlined.py": {
    "bytes": 11148,
    "sha256": "d22f258455f18405dfa723e2cc4ed408d35eeee9bacfdf071042b72dfafd4bb8",
    "git_blob": "181b3de59405a85481fdfd4bf87ea938565c90d3"
  },
  "tools/check_disk_init_anon_map_outlined_source_shard.py": {
    "bytes": 63974,
    "sha256": "18ee325e33e07dda0b4af14d17336a939516c2817adcfcf20d43cf1c373f9a57",
    "git_blob": "9bafcae5b0b03513d0a30d050cc1af7b41ea25dd"
  },
  "tools/check_disk_init_anon_map_outlined_source.py": {
    "bytes": 56419,
    "sha256": "cd43315cabd2dca41802a79f97b0a62e2fc4118da8bd03c0e1923dc7f941f497",
    "git_blob": "ba2b3d4e1ed5826b21d52344b65d5ef21869cd78"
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
  "validation/anon-map-outlined-source-8180/structural-mapping.json": {
    "bytes": 29022,
    "sha256": "d90176d08ac282a1f6d1c679899792e342805bdef7a4d041961d8802fa2989c9",
    "git_blob": "1b49635e4889f112f07cbac5fb66b90e2ee3b58f"
  },
  "validation/anon-map-outlined-source-8180/text-readback.json": {
    "bytes": 705,
    "sha256": "db21e92d76fb4feff5fcbacc7f1ea3327dcd2f4d457f38f54c545a6023d08618",
    "git_blob": "f09edfdea33df067ee0825f8d512997a512282e7"
  }
}''')


def need(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def exact_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")


def regular(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and not path.is_symlink(), "regular saved file: " + str(path))
    return info


def safe_path(root, name):
    need(type(name) is str and name and not Path(name).is_absolute()
         and all(part not in ("", ".", "..") for part in name.split("/")), "safe fixed relative name")
    path = root / name
    need(path.resolve().is_relative_to(root), "saved input outside root")
    for parent in path.parents:
        if parent == root:
            break
        need(not parent.is_symlink(), "no saved symlink parent")
    return path


def file_identity(path):
    info = regular(path)
    size = info.st_size
    sha = hashlib.sha256()
    git = hashlib.sha1(b"blob " + str(size).encode("ascii") + b"\0")
    count = 0
    with path.open("rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            count += len(block)
            sha.update(block)
            git.update(block)
    need(count == size and regular(path).st_size == size, "stable complete file extent")
    return {"bytes": count, "sha256": sha.hexdigest(), "git_blob": git.hexdigest()}


def read_bytes(path, expected=None):
    bound = expected["bytes"] if expected is not None else MAX_METADATA_BYTES
    need(regular(path).st_size <= bound, "bounded original pinned or supporting input")
    raw = path.read_bytes()
    observed = identity(raw)
    if expected is not None:
        need(observed == expected, "complete original identity: " + str(path))
    return raw


def inventory(root):
    rows = {}
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "no evidence symlink")
        if path.is_dir():
            continue
        info = regular(path)
        name = path.relative_to(root).as_posix()
        rows[name] = {**file_identity(path), "mode": stat.S_IMODE(info.st_mode)}
    return rows


def without_mode(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}


def select_pure_nodes(raw, origin, constants, functions):
    """Only pinned arithmetic fixture nodes; never select imports or classes."""
    tree = ast.parse(raw.decode("ascii"), filename=origin)
    lines = raw.splitlines(keepends=True)
    chosen, rows, got_constants, got_functions = [], [], set(), set()
    for node in tree.body:
        name = None
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id in constants):
            name = node.targets[0].id
            need(name not in got_constants, "unique selected pure constant")
            got_constants.add(name)
        elif isinstance(node, ast.FunctionDef) and node.name in functions:
            name = node.name
            need(name not in got_functions and not node.decorator_list, "unique plain pure function")
            got_functions.add(name)
        if name is not None:
            for inner in ast.walk(node):
                need(not isinstance(inner, (ast.Import, ast.ImportFrom, ast.ClassDef)),
                     "no imports/classes inside selected pure nodes")
                if isinstance(inner, ast.Name):
                    need(inner.id not in {"eval", "exec", "compile", "__import__", "open",
                                          "globals", "locals", "getattr", "setattr", "delattr"},
                         "no ambient execution/file hook in pure nodes")
            chosen.append(node)
            rows.append({"name": name, "kind": type(node).__name__,
                         "first_line": node.lineno, "last_line": node.end_lineno,
                         "source_segment": identity(b"".join(lines[node.lineno - 1:node.end_lineno]))})
    need(got_constants == set(constants) and got_functions == set(functions),
         "exact pure-node selection")
    return ast.Module(body=chosen, type_ignores=[]), rows


def arithmetic_namespace(saved):
    need(identity(saved[FIXTURE])["git_blob"] == FIXTURE_GIT
         and identity(saved[DRIVER]) == OBSERVERS[DRIVER], "fixed pure-node source bytes")
    tree, selection = select_pure_nodes(saved[FIXTURE], FIXTURE, CONSTANTS, PURE_FUNCTIONS)
    names = ("int", "str", "bytes", "bytearray", "list", "tuple", "set", "dict", "range",
             "len", "any", "all", "next", "min", "max", "enumerate", "zip",
             "sorted", "AssertionError")
    namespace = {"__builtins__": {name: getattr(builtins, name) for name in names},
                 "__name__": "_saved_anon_arithmetic_only", "struct": struct}
    exec(compile(tree, FIXTURE, "exec", dont_inherit=True, optimize=0), namespace)
    need(namespace["LOW"] == 0xC01000 and namespace["HIGH"] == 0x4000000
         and namespace["VA"] == 0x40200000 and namespace["SEED"] == 2026121208,
         "unchanged arithmetic fixture constants")
    enumerators, enumerator_rows = select_pure_nodes(saved[DRIVER], DRIVER, (), ENUMERATORS)
    namespace["random"] = random
    namespace["require"] = need
    namespace["identity"] = identity
    exec(compile(enumerators, DRIVER, "exec", dont_inherit=True, optimize=0), namespace)
    return namespace, selection, enumerator_rows


class ExpectedCases:
    """Mathematical fixture collector. No subject, model or provider field exists."""
    def __init__(self, namespace):
        self.f = namespace
        self.cases, self.histories, self.names = [], [], set()

    def check(self, kind, name, request, before, *, reply_size=None, phase="contract", lifetime=None):
        need(kind == "map" and type(name) is str and name not in self.names
             and len(self.cases) < MAX_CASES, "unique bounded map-only math case")
        self.names.add(name)
        length = 32 if reply_size is None else reply_size
        need(type(request) is bytes and type(before) is bytes
             and type(length) is int and 0 <= length <= 64
             and len(request) <= 4096 and len(before) <= 4096, "original finite root domains")
        reply = self.f["pattern"](length, 0xA7)
        status, after_reply, after_state = self.f["map_model"](request, reply, before)
        need(type(status) is int and 0 <= status < (1 << 32)
             and len(after_reply) == length and len(after_state) == len(before), "pure oracle result")
        self.cases.append({"name": name, "phase": phase, "lifetime": lifetime,
                           "roots": (request, reply, before),
                           "expected_status": status,
                           "expected_roots": (request, after_reply, after_state)})
        return status, after_reply, after_state


def expected_inventory(namespace):
    result = ExpectedCases(namespace)
    namespace["admission_cases"](result)
    for name in ENUMERATORS:
        namespace[name](result)
    need(0 < len(result.cases) <= MAX_CASES and len(result.histories) == 6, "original inventory bounds")
    rows = [{"index": index + 1, "name": case["name"], "phase": case["phase"],
             "lifetime": case["lifetime"], "root_lengths": [len(value) for value in case["roots"]],
             "before_payloads": [value.hex() for value in case["roots"]],
             "expected_status": case["expected_status"],
             "expected_after_payloads": [value.hex() for value in case["expected_roots"]]}
            for index, case in enumerate(result.cases)]
    plan = {"schema": "heptakernel.anon-map-outlined-fixture-inventory.v1",
            "cases": rows, "histories": result.histories,
            "ordinary_case_count": len(rows), "planned_alias_attempts": 6}
    return result, plan


def text_topology(raw):
    """Count fixed source labels/ops/edges as text; never evaluate an HIA value."""
    text = raw.decode("ascii")
    need(text.startswith("hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
                         "exports(" + EXPORT + ")\n"), "fixed closed textual header")
    functions, blocks, current_function, current_block = {}, {}, None, None
    for line in text.splitlines()[2:]:
        match = re.fullmatch(r"fn (\w+)\(.*\) -> \(\w+\) effects\([^)]*\) entry\((\w+)\)", line)
        if match:
            need(current_function is None and match[1] not in functions, "text function partition")
            current_function = match[1]
            functions[current_function] = {"entry": current_function + "." + match[2]}
            continue
        if line == "end":
            need(current_function is not None and current_block is not None
                 and blocks[current_block]["term"] is not None, "text function extent")
            current_function, current_block = None, None
            continue
        match = re.fullmatch(r"block (\w+)\([^)]*\)", line)
        if match:
            need(current_function is not None and (current_block is None or
                 blocks[current_block]["term"] is not None), "complete previous text block")
            current_block = current_function + "." + match[1]
            need(current_block not in blocks, "unique text block")
            blocks[current_block] = {"function": current_function, "ops": Counter(),
                                     "calls": Counter(), "term": None}
            continue
        need(current_block is not None and blocks[current_block]["term"] is None, "text block body")
        row = blocks[current_block]
        match = re.fullmatch(r"  (?:\w+:\w+|_) = ([a-z][a-z0-9_.]*)\([^)]*\)(?: \{.*\})?", line)
        if match:
            row["ops"][match[1]] += 1
            if match[1] == "call":
                target = re.search(r'\{"function":"(\w+)"\}$', line)
                need(target is not None, "fixed textual direct call")
                row["calls"][target[1]] += 1
            continue
        match = re.fullmatch(r"  ret\(\w+\)", line)
        if match:
            row["term"] = ("ret",)
            continue
        match = re.fullmatch(r"  jump (\w+)\([^)]*\)", line)
        if match:
            row["term"] = ("jump", current_function + "." + match[1])
            continue
        match = re.fullmatch(r"  branch \w+ (\w+)\([^)]*\) (\w+)\([^)]*\)", line)
        need(match is not None, "fixed textual terminator")
        row["term"] = ("branch", current_function + "." + match[1], current_function + "." + match[2])
    need(current_function is None and len(functions) in (6, 8), "complete fixed source partition")
    for name, fn in functions.items():
        need(fn["entry"] in blocks, "declared textual entry")
    for row in blocks.values():
        need(row["term"] is not None and all(target in blocks for target in row["term"][1:])
             and all(target in functions for target in row["calls"]), "closed textual edge/call names")
    structure = {"functions": len(functions), "blocks": len(blocks),
                 "statements": sum(sum(row["ops"].values()) + 1 for row in blocks.values()),
                 "internal_call_sites": sum(sum(row["calls"].values()) for row in blocks.values()),
                 "imports": 0, "operations": sorted({op for row in blocks.values() for op in row["ops"]})}
    return {"functions": functions, "blocks": blocks, "structure": structure}


def positive_counts(value, allowed, label):
    need(type(value) is dict and set(value) <= set(allowed), "receipt " + label + " names")
    need(all(type(count) is int and 0 < count <= 2000000 for count in value.values()),
         "receipt " + label + " positive integer counts")
    return Counter(value)


def nonzero(counter):
    return dict(sorted((key, value) for key, value in counter.items() if value))


def check_receipt_arithmetic(receipt, topology):
    need(set(receipt) == {
        "steps", "step_limit", "maximum_call_depth", "call_depth_limit", "function_entries",
        "block_entries", "operation_counts", "branch_counts", "buffer_byte_reads",
        "buffer_byte_writes", "written_positions", "loans_created", "loans_ended",
        "access_event_sha256"}, "complete unchanged core receipt keys")
    need(receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32
         and receipt["loans_created"] == receipt["loans_ended"] == 0, "original receipt bounds/no loans")
    functions, blocks = topology["functions"], topology["blocks"]
    entries = positive_counts(receipt["function_entries"], functions, "functions")
    visits = positive_counts(receipt["block_entries"], blocks, "blocks")
    ops = positive_counts(receipt["operation_counts"], topology["structure"]["operations"], "operations")
    branch_names = {name + suffix for name, row in blocks.items()
                    if row["term"][0] == "branch" for suffix in (":true", ":false")}
    branches = positive_counts(receipt["branch_counts"], branch_names, "branches")
    need(entries[EXPORT] == 1, "one saved public source entry")
    expected_calls, expected_ops, incoming, returns = Counter({EXPORT: 1}), Counter(), Counter(), Counter()
    for name, count in entries.items():
        incoming[functions[name]["entry"]] += count
    for name, count in visits.items():
        row = blocks[name]
        for op, multiplicity in row["ops"].items():
            expected_ops[op] += count * multiplicity
        for target, multiplicity in row["calls"].items():
            expected_calls[target] += count * multiplicity
        term = row["term"]
        if term[0] == "ret":
            returns[row["function"]] += count
        elif term[0] == "jump":
            incoming[term[1]] += count
        else:
            yes, no = branches[name + ":true"], branches[name + ":false"]
            need(yes + no == count, "branch outcomes sum to observed block visits")
            incoming[term[1]] += yes
            incoming[term[2]] += no
    need(nonzero(expected_calls) == receipt["function_entries"], "text-call weighted entry counts")
    need(nonzero(expected_ops) == receipt["operation_counts"], "text-operation weighted counts")
    need(nonzero(incoming) == receipt["block_entries"], "saved CFG-flow integer conservation")
    need(nonzero(returns) == receipt["function_entries"], "one return per saved function entry")
    need(all(name.rsplit(":", 1)[0] in visits for name in branches), "no branch in unvisited block")
    expected_steps = sum(entries.values()) + 2 * sum(visits.values()) + sum(ops.values())
    need(type(receipt["steps"]) is int and receipt["steps"] == expected_steps <= 2000000,
         "original tick accounting from saved counts")
    need(type(receipt["maximum_call_depth"]) is int
         and 1 <= receipt["maximum_call_depth"] <= min(32, sum(entries.values())),
         "reported peak depth lies within original bounds")
    return expected_steps


def original_guards(number):
    return (bytes((0x41 + number * 17 + i) & 255 for i in range(GUARD)),
            bytes((0xC1 + number * 11 + i) & 255 for i in range(GUARD)))


def hex_bytes(text, maximum, label):
    need(type(text) is str and len(text) <= 2 * maximum and len(text) % 2 == 0,
         label + " finite even hex extent")
    raw = bytes.fromhex(text)
    need(raw.hex() == text, label + " canonical complete lowercase hex")
    return raw


def allocation(row, payload, index, allocation_id):
    prefix, suffix = original_guards(index)
    expected = prefix + payload + suffix
    need(type(row) is dict and set(row) == {"allocation_id", "label", "payload_span",
         "allocation_bytes", "allocation_hex", "payload_hex", "prefix_hex", "suffix_hex"},
         "exact saved allocation fields")
    raw = hex_bytes(row["allocation_hex"], 4096 + 2 * GUARD, "full allocation")
    need(row["allocation_id"] == allocation_id and row["label"] == LABELS[index]
         and row["payload_span"] == [GUARD, GUARD + len(payload)]
         and row["allocation_bytes"] == len(expected) == len(raw), "allocation identity/shape")
    need(raw == expected and row["payload_hex"] == payload.hex()
         and row["prefix_hex"] == prefix.hex() and row["suffix_hex"] == suffix.hex(),
         "complete allocation/payload/two guards")
    return raw


def journal_review(raw, before, after, receipt):
    need(len(raw) % EVENT.size == 0 and len(raw) // EVENT.size <= MAX_EVENTS_PER_CALL,
         "complete bounded six-byte journal")
    current = [bytearray(value) for value in before]
    counts = (Counter(), Counter())
    positions, marked, hasher = {}, [], hashlib.sha256()
    for index, record in enumerate(EVENT.iter_unpack(raw)):
        kind, root, offset, octet, marker = record
        need(kind in (0, 1) and root in (0, 1, 2) and marker in (0, 1)
             and offset < len(current[root]), "journal record domain")
        label = LABELS[root]
        if kind == 0:
            need(current[root][offset] == octet, "saved read equals exact prior byte state")
        else:
            need(root != 0, "saved readonly request never written")
            current[root][offset] = octet
            positions.setdefault(label, set()).add(GUARD + offset)
        counts[kind][label] += 1
        hasher.update(f"{'read' if kind == 0 else 'write'}:{label}:{GUARD + offset}:{octet}\n".encode("ascii"))
        if marker:
            marked.append(index)
    need(tuple(bytes(value) for value in current) == tuple(after), "every byte after complete journal replay")
    need(nonzero(counts[0]) == receipt["buffer_byte_reads"]
         and nonzero(counts[1]) == receipt["buffer_byte_writes"], "original access counters")
    need({label: sorted(value) for label, value in sorted(positions.items())} == receipt["written_positions"],
         "exact written positions from all events")
    need(hasher.hexdigest() == receipt["access_event_sha256"], "original ordered access hash")
    need(sum(counts[0].values()) == receipt["operation_counts"].get("buffer.load", 0)
         and sum(counts[1].values()) == receipt["operation_counts"].get("buffer.store", 0),
         "one observed byte event per original buffer load/store")
    return marked


def normalized_journal(raw, request, expected_extra):
    records = tuple(EVENT.iter_unpack(raw))
    marked = [index for index, row in enumerate(records) if row[4]]
    need(len(marked) == (8 if expected_extra else 0), "only declared eight extra reads")
    if expected_extra:
        first = marked[0]
        need(marked == list(range(first, first + 8)), "eight contiguous marked records")
        need([records[first + i] for i in range(8)] ==
             [(0, 0, i, request[i], 1) for i in range(8)], "marked bytes are exact opcode reread")
        prior = records[:first]
        need(all(row[0] == 0 for row in prior), "reread precedes every write")
        need([row for row in prior if row[:2] == (0, 0)] ==
             [(0, 0, i, request[i], 0) for i in range(8)],
             "exactly original opcode reads precede additional reads")
    return b"".join(raw[index * EVENT.size:(index + 1) * EVENT.size]
                    for index, row in enumerate(records) if not row[4])


def alias_row(row, index):
    variant = VARIANTS[index // 3]
    pair = ((0, 1), (0, 2), (1, 2))[index % 3]
    need(row["kind"] == "caller_contract_refusal" and row["variant"] == variant
         and row["pair"] == list(pair) and row["status"] == "PRE_ENTRY_CONTRACT_REFUSAL"
         and type(row["reason"]) is str and "mutable view alias" in row["reason"],
         "ordered saved pre-entry alias refusal")
    shared = bytes((i * 19 + 0x35) & 255 for i in range(768))
    separate = bytes((i * 23 + 0x73) & 255 for i in range(768))
    views = [{"root": LABELS[i], "allocation": "shared" if i in pair else "separate",
              "span": ((32, 96), (48, 80), (64, 608))[i], "mutable": i > 0} for i in range(3)]
    for value in views:
        value["span"] = list(value["span"])
    need(row["views"] == views and row["allocations_before_hex"] ==
         row["allocations_after_hex"] == [shared.hex(), separate.hex()],
         "all saved alias bytes and exact view geometry")
    receipt = row["source_model"]
    need(receipt["step_limit"] == 2000000 and receipt["call_depth_limit"] == 32
         and receipt["steps"] == receipt["maximum_call_depth"] ==
         receipt["loans_created"] == receipt["loans_ended"] == 0,
         "alias bounds and zero entry/step/depth/loan")
    for name in ("function_entries", "block_entries", "operation_counts", "branch_counts",
                 "buffer_byte_reads", "buffer_byte_writes", "written_positions"):
        need(receipt[name] == {}, "alias no saved count/effect")
    need(receipt["access_event_sha256"] == hashlib.sha256(b"").hexdigest(),
         "alias empty ordered access stream")
    return variant, pair


def review_trace(path, expected, namespace, topologies):
    ordinary = aliases = total_bytes = allocation_bytes = extra_reads = 0
    raw_hash = hashlib.sha256()
    persistent = {}
    statuses = {name: Counter() for name in VARIANTS}
    phases, steps = Counter(), Counter()
    peaks = {name: 0 for name in VARIANTS}
    depths = {name: 0 for name in VARIANTS}
    event_totals = {name: Counter() for name in VARIANTS}
    with gzip.open(path, "rb") as stream:
        while True:
            raw = stream.readline(8 * 1024 * 1024 + 1)
            if not raw:
                break
            need(len(raw) <= 8 * 1024 * 1024 and raw.endswith(b"\n") and raw.strip(),
                 "complete finite trace row")
            total_bytes += len(raw)
            need(total_bytes <= MAX_RAW_TRACE_BYTES, "original raw trace bound")
            raw_hash.update(raw)
            row = exact_json(raw)
            if row["kind"] == "caller_contract_refusal":
                need(ordinary == len(expected.cases) and aliases < 6, "six alias rows follow all ordinary cases")
                alias_row(row, aliases)
                aliases += 1
                continue
            need(row["kind"] == "ordinary_differential" and aliases == 0
                 and ordinary < len(expected.cases), "ordered finite ordinary data rows")
            case = expected.cases[ordinary]
            need(row["index"] == ordinary + 1 and row["name"] == case["name"]
                 and row["phase"] == case["phase"] and row["lifetime"] == case["lifetime"]
                 and row["status"] == "PASS", "case identity/order/status")
            need(row["before_payloads"] == [value.hex() for value in case["roots"]]
                 and row["expected_status"] == case["expected_status"]
                 and row["expected_after_payloads"] ==
                 [value.hex() for value in case["expected_roots"]], "complete independently expected roots")
            need(namespace["map_model"](*case["roots"]) ==
                 (case["expected_status"], case["expected_roots"][1], case["expected_roots"][2]),
                 "pure mathematical expectation remains exact")
            need(set(row["variants"]) == set(VARIANTS), "two fixed saved variants")
            journals = {}
            for variant in VARIANTS:
                observed = row["variants"][variant]
                need(observed["export_call_started"] is True and observed["export_call_returned"] is True
                     and type(observed["status"]) is int
                     and observed["status"] == case["expected_status"]
                     and observed["allocation_disjointness"] == "three distinct bytearray objects",
                     "saved call attribution and declared root relation")
                need(len(observed["allocations_before"]) == len(observed["allocations_after"]) == 3,
                     "all three saved roots")
                for index in range(3):
                    aid = (variant + ":" + case["lifetime"] + ":persistent-state"
                           if index == 2 and case["lifetime"] is not None
                           else variant + ":" + case["name"] + ":" + LABELS[index])
                    before = allocation(observed["allocations_before"][index], case["roots"][index], index, aid)
                    after = allocation(observed["allocations_after"][index], case["expected_roots"][index], index, aid)
                    allocation_bytes += len(before)
                    if index == 0:
                        need(before == after, "entire saved readonly allocation preserved")
                    if index == 2 and case["lifetime"] is not None:
                        if aid in persistent:
                            need(persistent[aid] == before, "complete saved persistent-state continuity")
                        persistent[aid] = after
                journal = hex_bytes(observed["access_events_hex"],
                                    MAX_EVENTS_PER_CALL * EVENT.size, "full journal")
                need(identity(journal) == observed["access_events"], "original journal whole-byte identity")
                receipt = observed["source_model"]
                check_receipt_arithmetic(receipt, topologies[variant])
                journal_review(journal, case["roots"], case["expected_roots"], receipt)
                journals[variant] = journal
                statuses[variant][str(observed["status"])] += 1
                steps[variant] += receipt["steps"]
                peaks[variant] = max(peaks[variant], receipt["steps"])
                depths[variant] = max(depths[variant], receipt["maximum_call_depth"])
                event_totals[variant]["reads"] += sum(receipt["buffer_byte_reads"].values())
                event_totals[variant]["writes"] += sum(receipt["buffer_byte_writes"].values())
            request, reply, state = case["roots"]
            valid = len(reply) == 32 and len(request) >= 8 and namespace["decode_book"](state) is not None
            extra = valid and struct.unpack_from("<Q", request)[0] != 0
            need(normalized_journal(journals["original"], request, False) == journals["original"],
                 "original has no marked extra event")
            normalized = normalized_journal(journals["outlined"], request, extra)
            need(normalized == journals["original"]
                 and identity(normalized) == row["normalized_event_identity"]
                 and row["extra_request_reads"] == 8 * int(extra),
                 "full ordered differential event equality after exact declared deletion")
            old_calls = row["variants"]["original"]["source_model"]["function_entries"]
            new_calls = dict(row["variants"]["outlined"]["source_model"]["function_entries"])
            need(new_calls.pop("anon_map_transition", 0) == int(extra)
                 and new_calls.pop("anon_map_query", 0) == int(valid and not extra),
                 "two declared outline helper multiplicities")
            if extra:
                need(new_calls.get("read_req", 0) >= 1, "declared additional read helper")
                new_calls["read_req"] -= 1
                if new_calls["read_req"] == 0:
                    del new_calls["read_req"]
            need(new_calls == old_calls, "all remaining original helper entry counts")
            ordinary += 1
            phases[case["phase"]] += 1
            extra_reads += 8 * int(extra)
    need(ordinary == len(expected.cases) and aliases == 6 and len(persistent) == 12,
         "whole finite trace completed, two variants of six persistent histories")
    replay = {"ordinary_differential_cases": ordinary, "contract_refusals": aliases,
              "source_entries_and_returns": 2 * ordinary,
              "extra_request_octet_reads": extra_reads,
              "uncompressed_bytes": total_bytes, "uncompressed_sha256": raw_hash.hexdigest(),
              "status_counts": {name: nonzero(value) for name, value in statuses.items()},
              "phase_counts": nonzero(phases), "total_source_steps": dict(steps),
              "maximum_case_steps": peaks, "maximum_case_depth": depths,
              "persistent_state_allocations": 12, "additional_HIA_calls_during_readback": 0}
    counters = {
        "original_export_attempts": ordinary, "original_export_returns": ordinary,
        "outlined_export_attempts": ordinary, "outlined_export_returns": ordinary,
        "complete_allocation_bytes_compared": allocation_bytes,
        "completed_differential_cases": ordinary, "extra_request_octet_reads": extra_reads,
        "contract_attempts": 6, "contract_refusals": 6}
    return replay, counters, {name: dict(value) for name, value in event_totals.items()}





MAX_EVIDENCE_FILE = 64 * 1024 * 1024
MAX_TAR = 128 * 1024 * 1024
FILE_MARK = "HEPTAKERNEL_ANON_SHARD_MODEL_FILE_V1 "
PART_MARK = "HEPTAKERNEL_ANON_SHARD_MODEL_PART_V1 "
MODEL_SCHEMA = "heptakernel.anon-map-outlined-source-model-shard.v1"
MODEL_STATUS = "SOURCE_MODEL_DIFFERENTIAL_SHARD_PASS"
CI_SCHEMA = "heptakernel.anon-map-outlined-source-shard-ci.v1"
CI_STATUS = "SOURCE_MODEL_SHARD_CI_PASS"
SHARD_COUNTS = (398, 393, 399)
MODEL_EXTRA_FILES = {"fixture-selection.json", "fixture-inventory.json",
                     "shard-selection.json", "cases.jsonl.gz", "report.json"}


def write_verified(path, raw):
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            need(stream.write(raw) == len(raw), "complete new derived-file write")
            stream.flush()
        path.chmod(0o600)
        need(read_bytes(path, identity(raw)) == raw, "whole new derived-file readback")
    except BaseException as primary:
        if created:
            try:
                path.unlink(missing_ok=True)
            except BaseException as cleanup:
                try:
                    primary.add_note("new-file cleanup: " + type(cleanup).__name__ + ": " + str(cleanup))
                except BaseException:
                    pass
        raise


def bound_original(root, name, spec, retained):
    path = safe_path(root, relative(name))
    raw = read_bytes(path, spec)
    mode = stat.S_IMODE(regular(path).st_mode)
    retained.append((path, spec, mode))
    return raw


def final_original_readback(retained):
    for path, expected, mode in retained:
        need(file_identity(path) == expected and stat.S_IMODE(regular(path).st_mode) == mode,
             "every complete original input remains byte-identical with the same mode")


def natural(value, maximum, label):
    need(type(value) is int and 0 <= value <= maximum, label)
    return value

def hex_text(value, digits, label):
    need(type(value) is str and len(value) == digits
         and all(c in "0123456789abcdef" for c in value), label)
    return value

def id_spec(value):
    need(type(value) is dict and set(value) == {"bytes", "sha256", "git_blob"},
         "complete byte identity only")
    natural(value["bytes"], MAX_EVIDENCE_FILE, "identity byte bound")
    hex_text(value["sha256"], 64, "SHA256")
    hex_text(value["git_blob"], 40, "Git blob")
    return value

def relative(value):
    need(type(value) is str and value and not value.startswith("/")
         and "\\" not in value and "\0" not in value
         and all(part not in ("", ".", "..") for part in value.split("/")),
         "canonical relative data path")
    return value

def decode_transport(raw):
    need(raw.endswith(b"\n") and b"\n" not in raw[:-1] and b"\r" not in raw,
         "one canonical base64 line and final LF")
    data = base64.b64decode(raw[:-1], validate=True)
    need(base64.b64encode(data) + b"\n" == raw, "canonical complete base64 roundtrip")
    return data

def recover_log_files(raw_log):
    headers, fragments = {}, {}
    allowed = {"evidence.tar.gz", "archive-manifest.json", "run/report.json", "run/model/report.json"}
    for saved_line in raw_log.decode("utf-8-sig").splitlines():
        timestamp, separator, text = saved_line.partition(" ")
        if not separator or not timestamp.endswith("Z") or "T" not in timestamp:
            continue
        if text.startswith(FILE_MARK):
            row = exact_json(text[len(FILE_MARK):].encode("utf-8"))
            need(set(row) == {"name", "bytes", "sha256", "git_blob", "encoding", "part_chars", "parts"},
                 "complete file export header")
            name = row["name"]
            need(name in allowed and name not in headers, "unique expected exported file")
            need(row["encoding"] == "base64" and row["part_chars"] == 4096, "fixed export encoding")
            id_spec({key: row[key] for key in ("bytes", "sha256", "git_blob")})
            natural(row["parts"], 65536, "bounded export parts")
            need(row["parts"] > 0, "nonempty required export")
            headers[name], fragments[name] = row, []
        elif text.startswith(PART_MARK):
            row = exact_json(text[len(PART_MARK):].encode("utf-8"))
            need(set(row) == {"name", "index", "parts", "base64"}, "complete file export part")
            name = row["name"]
            need(name in headers and row["parts"] == headers[name]["parts"]
                 and type(row["index"]) is int and row["index"] == len(fragments[name]),
                 "ordered unique complete export parts")
            need(type(row["base64"]) is str and 0 < len(row["base64"]) <= 4096, "part length")
            if row["index"] + 1 < row["parts"]:
                need(len(row["base64"]) == 4096, "full nonfinal part")
            fragments[name].append(row["base64"])
    need(set(headers) == allowed, "all four original exports are present")
    result = {}
    for name in sorted(allowed):
        header = headers[name]
        need(len(fragments[name]) == header["parts"], "complete part count")
        encoded = "".join(fragments[name]).encode("ascii")
        value = base64.b64decode(encoded, validate=True)
        need(base64.b64encode(value) == encoded, "whole canonical exported bytes")
        need(identity(value) == {key: header[key] for key in ("bytes", "sha256", "git_blob")},
             "complete original exported file identity")
        result[name] = value
    return result, headers

def unpack_archive(packed, expected_members):
    # A fixed gzip/USTAR data reader; no filesystem extraction or source parser.
    need(len(packed) >= 18 and packed[:4] == b"\x1f\x8b\x08\x00"
         and packed[4:8] == b"\0\0\0\0", "one ordinary mtime-zero gzip member")
    reader = zlib.decompressobj(31)
    raw = reader.decompress(packed, MAX_TAR + 1)
    need(len(raw) <= MAX_TAR and not reader.unconsumed_tail, "bounded complete gzip data")
    raw += reader.flush()
    need(len(raw) <= MAX_TAR and reader.eof and not reader.unused_data, "complete CRC/ISIZE and no gzip suffix")
    need(len(raw) % 512 == 0, "whole USTAR blocks")
    members, offset = {}, 0
    def field(header, start, size):
        raw_field = header[start:start + size]
        head, separator, tail = raw_field.partition(b"\0")
        if separator:
            need(not any(tail), "canonical NUL-padded tar field")
        return head
    def octal(header, start, size):
        value = header[start:start + size].strip(b" \0")
        need(bool(value) and all(48 <= c <= 55 for c in value), "ordinary tar octal field")
        return int(value, 8)
    while offset < len(raw):
        header = raw[offset:offset + 512]
        if not any(header):
            need(len(raw) - offset >= 1024 and not any(raw[offset:]), "complete tar zero trailer")
            break
        need(len(members) < 53 and header[257:263] == b"ustar\0"
             and header[263:265] == b"00" and header[156:157] in (b"0", b"\0"),
             "only the fifty-three expected USTAR regular members")
        name = field(header, 0, 100)
        prefix = field(header, 345, 155)
        path = (prefix + b"/" + name if prefix else name).decode("utf-8")
        relative(path)
        need(path in expected_members and path not in members, "unique expected tar name")
        size = octal(header, 124, 12)
        mode = octal(header, 100, 8)
        need(mode == expected_members[path]["mode"] and 0 <= mode <= 0o777 and not mode & 0o111
             and octal(header, 108, 8) == octal(header, 116, 8) == octal(header, 136, 12) == 0,
             "exact original nonexecutable mode and zero uid/gid/mtime")
        need(octal(header, 148, 8) == sum(header[:148]) + 8 * 32 + sum(header[156:]), "USTAR header checksum")
        need(not field(header, 157, 100) and not field(header, 265, 32)
             and not field(header, 297, 32), "no link or user/group name")
        need(size <= MAX_EVIDENCE_FILE and offset + 512 + size <= len(raw), "bounded full member bytes")
        content = raw[offset + 512:offset + 512 + size]
        need(identity(content) == {key: expected_members[path][key]
                                  for key in ("bytes", "sha256", "git_blob")}, "whole original member identity")
        padding = (-size) % 512
        need(not any(raw[offset + 512 + size:offset + 512 + size + padding]), "zero member padding")
        members[path] = content
        offset += 512 + size + padding
    need(offset < len(raw) and set(members) == set(expected_members), "complete exact archive membership")
    return members, {"gzip": identity(packed), "uncompressed_tar_bytes": len(raw),
                     "regular_members": len(members), "regular_member_bytes": sum(map(len, members.values())),
                     "all_regular_payloads_hashed": True, "gzip_crc_and_isize_checked": True}



def descriptors():
    # This gate precedes evidence/source reads, fixture work and output creation.
    need(type(CI_BINDING) is dict and type(ACTUAL_PINS) is dict,
         "PENDING: exact CI source and all three successful shard evidence pins are unbound")
    need(set(CI_BINDING) == {"schema", "source_review", "runner", "workflow", "archive_schema",
                             "run_output_relative_pattern", "model_output_relative_pattern"},
         "closed reviewed CI binding")
    need(CI_BINDING["schema"] == "heptakernel.anon-map-outlined-shards-CI-binding.v1",
         "fixed CI binding schema")
    ci_inputs = dict(MODEL_INPUTS)
    for role in ("source_review", "runner", "workflow"):
        row = CI_BINDING[role]
        need(type(row) is dict and set(row) == {"path", "identity"}, "one exact CI source role")
        name = relative(row["path"])
        id_spec(row["identity"])
        need(name not in ci_inputs, "distinct complete CI source inputs")
        ci_inputs[name] = row["identity"]
    need(CI_BINDING["runner"]["path"].startswith("tools/")
         and CI_BINDING["runner"]["path"].endswith(".py")
         and CI_BINDING["workflow"]["path"].startswith(".github/workflows/")
         and CI_BINDING["workflow"]["path"].endswith(".yml"), "reviewed active CI source roles")
    need(CI_BINDING["run_output_relative_pattern"] ==
         "build/anon-map-outlined-source-model-shard-{index}/run"
         and CI_BINDING["model_output_relative_pattern"] ==
         "build/anon-map-outlined-source-model-shard-{index}/run/model",
         "three fixed isolated original output paths")
    need(type(CI_BINDING["archive_schema"]) is str and CI_BINDING["archive_schema"],
         "fixed original archive schema")
    need(len(MODEL_INPUTS) == 20 and len(ci_inputs) == 23, "exact20 model and23 CI source inputs")
    for name, row in MODEL_INPUTS.items():
        relative(name)
        id_spec(row)
    p = ACTUAL_PINS
    need(set(p) == {"schema", "run_id", "source_commit", "run_attempt", "api_files", "shards"},
         "closed three-shard actual descriptor")
    need(p["schema"] == "heptakernel.anon-map-outlined-shards-actual-pins.v1"
         and type(p["run_id"]) is int and p["run_id"] > 0
         and type(p["run_attempt"]) is int and p["run_attempt"] == 1,
         "single exact completed matrix run")
    hex_text(p["source_commit"], 40, "exact source commit")
    need(set(p["api_files"]) == {"api-run.json", "api-jobs.json", "api-artifacts.json"},
         "three complete original API documents")
    for row in p["api_files"].values():
        id_spec(row)
    need(type(p["shards"]) is list and len(p["shards"]) == 3, "exactly three shard evidence records")
    model_names = {"inputs/" + name for name in MODEL_INPUTS} | MODEL_EXTRA_FILES
    expected_members = {"model/" + name for name in model_names}
    expected_members |= {"inputs/" + name for name in ci_inputs}
    expected_members |= {"driver.stdout", "driver.stderr", "invocation-start.json",
                         "invocation-result.json", "report.json"}
    need(len(model_names) == 25 and len(expected_members) == 53, "closed full original membership")
    jobs, artifacts = set(), set()
    for index, shard in enumerate(p["shards"]):
        need(type(shard) is dict
             and set(shard) == {"shard_index", "job_id", "job_name", "files", "archive",
                                "members", "artifact", "model_report", "CI_report"}
             and type(shard["shard_index"]) is int and shard["shard_index"] == index,
             "ordered exact shard0,1,2 descriptors")
        natural(shard["job_id"], (1 << 53) - 1, "job id")
        need(shard["job_id"] > 0 and shard["job_id"] not in jobs
             and type(shard["job_name"]) is str and shard["job_name"], "distinct recorded matrix jobs")
        jobs.add(shard["job_id"])
        need(set(shard["files"]) == {"job.log", "archive-manifest.json", "evidence.tar.gz.b64"},
             "complete original log and inner archive transport")
        for row in shard["files"].values():
            id_spec(row)
        for key in ("archive", "model_report", "CI_report"):
            id_spec(shard[key])
        need(type(shard["members"]) is dict and set(shard["members"]) == expected_members,
             "exact53 original regular archive members")
        for name, row in shard["members"].items():
            relative(name)
            need(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"},
                 "complete original archive payload and mode")
            id_spec(without_mode(row))
            natural(row["mode"], 0o777, "ordinary archived mode")
            need(not row["mode"] & 0o111, "no executable archived mode")
        need(without_mode(shard["members"]["model/report.json"]) == shard["model_report"]
             and without_mode(shard["members"]["report.json"]) == shard["CI_report"],
             "original report identities are full archived payload identities")
        artifact = shard["artifact"]
        need(type(artifact) is dict and set(artifact) == {"id", "name", "size_in_bytes", "digest"},
             "outer artifact metadata is separate from acquired inner bytes")
        natural(artifact["id"], (1 << 53) - 1, "artifact id")
        need(artifact["id"] > 0 and artifact["id"] not in artifacts, "distinct original artifact ids")
        artifacts.add(artifact["id"])
        natural(artifact["size_in_bytes"], MAX_RAW_TRACE_BYTES, "outer artifact metadata size")
        need(type(artifact["name"]) is str and artifact["name"]
             and type(artifact["digest"]) is str and artifact["digest"].startswith("sha256:")
             and len(artifact["digest"]) == 71, "complete recorded outer artifact metadata")
        hex_text(artifact["digest"][7:], 64, "outer artifact digest")
    return p, ci_inputs


def independent_partition(plan):
    need(plan["schema"] == "heptakernel.anon-map-outlined-fixture-inventory.v1"
         and plan["ordinary_case_count"] == 1190 and len(plan["cases"]) == 1190
         and plan["planned_alias_attempts"] == 6 and len(plan["histories"]) == 6,
         "the complete unchanged original plan")
    history_map, assignments = {}, []
    for position, row in enumerate(plan["histories"]):
        need(row["lifetime"] == "original-map-history-" + str(position)
             and type(row["seed"]) is int and row["seed"] == 2026121208 + position,
             "actual original planned lifetime/seed identity")
        destination = row["seed"] % 3
        history_map[row["lifetime"]] = destination
        assignments.append({"history_ordinal": position, "lifetime": row["lifetime"],
                            "seed": row["seed"], "shard_index": destination})
    ordinals = [[], [], []]
    for position, row in enumerate(plan["cases"]):
        need(row["index"] == position + 1, "all original global indices")
        if row["lifetime"] is None:
            destination = position % 3
        else:
            need(row["lifetime"] in history_map, "complete original lifetime membership")
            destination = history_map[row["lifetime"]]
        ordinals[destination].append(position + 1)
    need(tuple(map(len, ordinals)) == SHARD_COUNTS
         and sorted(value for group in ordinals for value in group) == list(range(1, 1191)),
         "exact disjoint complete partition")
    results = []
    for index in range(3):
        histories = [row for row in plan["histories"] if history_map[row["lifetime"]] == index]
        need(len(histories) == 2, "two complete histories for every shard")
        expected_selection = {
            "schema": "heptakernel.anon-map-outlined-source-shard-selection.v1",
            "shard_count": 3, "shard_index": index,
            "original_full_fixture_inventory": FULL_PLAN_ID,
            "full_planned_differential_cases": 1190,
            "selected_planned_differential_cases": len(ordinals[index]),
            "global_ordinal_base": 1,
            "nonhistory_rule": "(global ordinal - 1) modulo3",
            "history_rule": "whole original history assigned by its actual planned seed modulo3",
            "all_history_assignments": assignments,
            "selected_global_ordinals": ordinals[index],
            "selected_case_names": [plan["cases"][ordinal - 1]["name"] for ordinal in ordinals[index]],
            "selected_histories": histories,
            "planned_pre_entry_alias_attempts": 6 if index == 0 else 0,
            "global_relative_order_preserved": True,
            "complete_original_fixture_and_RNG_construction_before_selection": True,
            "cross_shard_model_state_or_checkpoint_used": False,
            "combined_union_qualified": False,
        }
        results.append(expected_selection)
    return results





def completed_provenance(evidence_root, pins, retained):
    api = {}
    for name, spec in pins["api_files"].items():
        api[name] = exact_json(bound_original(evidence_root, name, spec, retained))
    run, jobs, artifacts = api["api-run.json"], api["api-jobs.json"], api["api-artifacts.json"]
    need(run["id"] == pins["run_id"] and run["head_sha"] == pins["source_commit"]
         and run["head_branch"] == BRANCH and run["event"] == "push"
         and run["path"] == CI_BINDING["workflow"]["path"]
         and run["run_attempt"] == pins["run_attempt"] == 1
         and run["status"] == "completed" and run["conclusion"] == "success",
         "actual one completed successful original matrix run at the exact source")
    need(run["repository"]["full_name"] == REPOSITORY,
         "original official repository attribution")
    need(type(jobs["jobs"]) is list and jobs["total_count"] == len(jobs["jobs"]) == 3,
         "complete original three-job API page")
    by_job = {}
    for job in jobs["jobs"]:
        need(job["id"] not in by_job, "unique original matrix job")
        by_job[job["id"]] = job
    need(set(by_job) == {row["job_id"] for row in pins["shards"]},
         "exact original three job identities")
    required_steps = {
        "Check exact clean tracked source commit",
        "Run this fixed original model shard once and preserve original bytes",
        "Recheck exact tracked source after the attempt",
        "Preserve this shard original model and parent evidence including failures",
    }
    for shard in pins["shards"]:
        job = by_job[shard["job_id"]]
        need(job["run_id"] == pins["run_id"] and job["name"] == shard["job_name"]
             and job["head_sha"] == pins["source_commit"]
             and job["status"] == "completed" and job["conclusion"] == "success",
             "each exact original job actually completed successfully")
        steps = job["steps"]
        need(type(steps) is list and steps
             and len({row["number"] for row in steps}) == len(steps)
             and all(row["status"] == "completed"
                     and row["conclusion"] in ("success", "skipped") for row in steps),
             "all original steps have terminal recorded results")
        for name in required_steps:
            matches = [row for row in steps if row["name"] == name]
            need(len(matches) == 1 and matches[0]["conclusion"] == "success",
                 "required original source/model/custody step succeeded: " + name)
    need(type(artifacts["artifacts"]) is list
         and artifacts["total_count"] == len(artifacts["artifacts"]) == 3,
         "complete original three-artifact API page")
    by_artifact = {}
    for row in artifacts["artifacts"]:
        need(row["id"] not in by_artifact, "unique original outer artifact")
        by_artifact[row["id"]] = row
    need(set(by_artifact) == {row["artifact"]["id"] for row in pins["shards"]},
         "exact corresponding outer artifact metadata")
    for shard in pins["shards"]:
        expected = shard["artifact"]
        actual = by_artifact[expected["id"]]
        need({key: actual[key] for key in expected} == expected
             and actual["name"] == "anon-map-outlined-source-model-shard-" + str(shard["shard_index"]),
             "exact original artifact name/id/size/digest metadata")
        origin = actual["workflow_run"]
        need(origin["id"] == pins["run_id"] and origin["head_sha"] == pins["source_commit"]
             and origin["head_branch"] == BRANCH, "outer artifact attributed to this exact source run")
    return {
        "run_id": pins["run_id"], "source_commit": pins["source_commit"], "run_attempt": 1,
        "original_API_identities": pins["api_files"],
        "jobs": [{"shard_index": row["shard_index"], "job_id": row["job_id"],
                  "job_name": row["job_name"], "artifact_metadata": row["artifact"]}
                 for row in pins["shards"]],
        "all_three_jobs_and_required_steps_completed_successfully": True,
        "original_outer_ZIP_bytes_acquired_or_checked": False,
        "inner_archive_transport_checked_separately": True,
        "offline_GitHub_service_attestation_performed": False,
    }


def original_packet(evidence_root, descriptor, ci_inputs, sources, retained):
    index = descriptor["shard_index"]
    base = safe_path(evidence_root, "shard-" + str(index))
    need(base.is_dir() and not base.is_symlink(), "one restored original shard directory")
    raw_files = {name: bound_original(base, name, wanted, retained)
                 for name, wanted in descriptor["files"].items()}
    packed = decode_transport(raw_files["evidence.tar.gz.b64"])
    need(identity(packed) == descriptor["archive"], "original inner archive complete bytes")
    exported, headers = recover_log_files(raw_files["job.log"])
    need(exported["evidence.tar.gz"] == packed
         and exported["archive-manifest.json"] == raw_files["archive-manifest.json"],
         "all original archive bytes restored from the original complete job log")
    manifest = exact_json(raw_files["archive-manifest.json"])
    need(manifest["schema"] == CI_BINDING["archive_schema"]
         == "heptakernel.anon-map-outlined-source-shard-ci-archive.v1"
         and manifest["archive"] == descriptor["archive"]
         and manifest["members"] == descriptor["members"]
         and manifest["all_regular_members_whole_byte_readback"] is True,
         "fixed original archive schema and complete frozen membership")
    members, archive_review = unpack_archive(packed, descriptor["members"])
    need(exported["run/report.json"] == members["report.json"]
         and exported["run/model/report.json"] == members["model/report.json"],
         "both original report byte sequences equal their log-exported originals")
    run_root = safe_path(base, "run")
    need(run_root.is_dir() and not run_root.is_symlink(), "restored original run tree")
    initial = inventory(run_root)
    need(initial == descriptor["members"] and len(initial) == 53,
         "all fifty-three restored original files and original modes")
    for name, raw in members.items():
        saved = bound_original(run_root, name, without_mode(initial[name]), retained)
        need(saved == raw and stat.S_IMODE(regular(safe_path(run_root, name)).st_mode) == initial[name]["mode"],
             "each restored original byte and mode equals the checked archive member")
    for name, wanted in ci_inputs.items():
        need(members["inputs/" + name] == sources[name]
             and identity(sources[name]) == wanted
             and initial["inputs/" + name]["mode"] == 0o600,
             "complete fixed CI source snapshot: " + name)
    for name in MODEL_INPUTS:
        need(members["model/inputs/" + name] == sources[name],
             "complete original model source snapshot: " + name)
    for name in ("driver.stdout", "driver.stderr", "invocation-start.json",
                 "invocation-result.json", "report.json"):
        need(initial[name]["mode"] == 0o600, "original parent-created file mode")
    for name, row in initial.items():
        if name.startswith("model/"):
            need(row["mode"] & 0o400 and not row["mode"] & 0o7111 and not row["mode"] & 0o022,
                 "original readable nonexecutable model file mode, without forcing mode600")
    model_raw, ci_raw = members["model/report.json"], members["report.json"]
    need(identity(model_raw) == descriptor["model_report"]
         and identity(ci_raw) == descriptor["CI_report"], "two frozen complete original reports")
    return {
        "shard_index": index, "run_root": run_root, "members": initial,
        "model": exact_json(model_raw), "ci": exact_json(ci_raw),
        "model_raw": model_raw, "ci_raw": ci_raw,
        "selection_raw": members["model/shard-selection.json"],
        "fixture_selection_raw": members["model/fixture-selection.json"],
        "fixture_inventory_raw": members["model/fixture-inventory.json"],
        "stdout": members["driver.stdout"], "stderr": members["driver.stderr"],
        "invocation_start_raw": members["invocation-start.json"],
        "invocation_result_raw": members["invocation-result.json"],
        "trace_path": safe_path(run_root, "model/cases.jsonl.gz"),
        "transport": {"files": {name: identity(raw) for name, raw in raw_files.items()},
                      "export_headers": headers, "all_four_original_exports_equal_archive_bytes": True},
        "archive_review": archive_review,
    }



def check_packet_model(packet, selection, sources, topologies):
    model, ci = packet["model"], packet["ci"]
    index, count = packet["shard_index"], SHARD_COUNTS[packet["shard_index"]]
    aliases = 6 if index == 0 else 0
    need(model["schema"] == MODEL_SCHEMA and model["status"] == MODEL_STATUS
         and model["shard_count"] == 3 and model["shard_index"] == index
         and model["combined_union_qualified"] is False,
         "complete positive original shard report, with union explicitly unqualified")
    expected_inputs = {name: identity(sources[name]) for name in MODEL_INPUTS if name != SHARD_DRIVER}
    need(model["source_input_count"] == 20 and model["source_inputs"] == expected_inputs
         and model["driver"] == {"path": SHARD_DRIVER, **MODEL_INPUTS[SHARD_DRIVER]}
         and model["original_driver_baseline"] == MODEL_INPUTS[DRIVER],
         "all nineteen model inputs and the separate exact shard driver")
    need(model["original_full_fixture_inventory"] == FULL_PLAN_ID
         and model["full_planned_differential_cases"] == 1190
         and model["full_planned_history_count"] == 6,
         "same original full fixture plan in every shard")
    need(identity(packet["fixture_inventory_raw"]) == FULL_PLAN_ID
         and exact_json(packet["selection_raw"]) == selection
         and model["shard_selection"] == identity(packet["selection_raw"])
         and model["selected_global_ordinals"] == selection["selected_global_ordinals"]
         and model["histories"] == selection["selected_histories"]
         and model["ordinary_history_count"] == 2, "independently recomputed exact whole-history selection")
    need(model["completed_differential_cases"] == count
         and model["source_model_export_entries"] == model["source_model_export_returns"] == 2 * count
         and model["pre_entry_alias_attempts"] == model["pre_entry_alias_refusals"] == aliases,
         "actual shard entries/returns separated from pre-entry alias refusals")
    need(model["verified_python_loads"] == {
        "model_core": MODEL_INPUTS[CORE],
        "fixture_selected_from_complete_raw": MODEL_INPUTS[FIXTURE],
        "model_loaded_from_same_verified_bytes": True,
        "core_primitives_or_validator_changed": False,
        "source_model_controls_rerun": False,
        "new_interpreter_implemented": False}, "unchanged original core and selected original fixture")
    need(model["source_structure"] == {
        variant: topologies[variant]["structure"] for variant in VARIANTS},
        "original reported source-text bookkeeping for both exact HIA inputs")
    need(model["execution_scope"] ==
         "original17640 Python source model on ordinary allocated bytearrays",
         "unchanged ordinary model scope")
    need(model["executions"] == {
        "author_processes": 0, "native_compilers": 0, "linkers": 0,
        "native_subject_entries": 0, "native_library_loads": 0,
        "providers": 0, "guests": 0, "privileged_operations": 0},
        "original model excludes every native/provider/compiler operation")
    for name in ("all_inputs_and_complete_artifacts_reread",
                 "full_expected_actual_buffers_and_guards_saved", "full_ordered_access_journals_saved"):
        need(model[name] is True, "complete original source-model evidence: " + name)
    need(model["native_or_full_runtime_qualified"] is False and model["stack_budget_qualified"] is False
         and model["remaining_component_policy_bytes"] == 76480
         and model["component_reservation_bytes"] == 65536,
         "the unchanged model result does not qualify the component stack or runtime")
    model_files = {name[len("model/"):]: row for name, row in packet["members"].items()
                   if name.startswith("model/")}
    model_artifacts = {name: without_mode(row) for name, row in model_files.items()
                       if name != "report.json"}
    need(len(model_files) == 25 and model["artifact_count"] == 24
         and model["artifact_inventory"] == model_artifacts,
         "all twenty-four original model artifact identities and its separate raw report")
    need(type(model["source_root"]) is str and Path(model["source_root"]).is_absolute()
         and str(Path(model["source_root"])) == model["source_root"],
         "original declared canonical checkout path")
    need(type(model["host_python"]["version"]) is str
         and model["host_python"]["version"].startswith("3.12.")
         and type(model["host_python"]["executable"]) is str
         and Path(model["host_python"]["executable"]).is_absolute(),
         "the recorded original Python3.12 family and executable path")
    need(ci["schema"] == CI_SCHEMA and ci["status"] == CI_STATUS
         and ci["repository"] == REPOSITORY and ci["source_commit"] == ACTUAL_PINS["source_commit"]
         and ci["source_ref"] == "refs/heads/" + BRANCH
         and ci["shard_count"] == 3 and ci["shard_index"] == index,
         "positive original CI receipt attributed to the exact completed run")
    ci_ids = {name: identity(raw) for name, raw in sources.items()}
    need(ci["source_input_count"] == 23 and ci["inputs"] == ci_ids,
         "all twenty-three frozen CI source bytes")
    need(ci["python_version"] == model["host_python"]["version"]
         and ci["model_driver_spawn_attempts"] == ci["model_driver_process_starts"] == 1,
         "one original Python model child in this job")
    zero_keys = ("author_process_starts", "compiler_processes", "linker_processes",
                 "native_subject_entries", "provider_entries", "library_loads",
                 "native_prelink_entries", "guest_entries")
    need(all(type(ci[name]) is int and ci[name] == 0 for name in zero_keys),
         "all original excluded process and native counters remain zero")
    false_keys = ("runtime_activation", "new_HIA_interpreter_or_validator",
                  "independent_saved_data_qualification_performed_by_wrapper",
                  "combined_union_qualified", "independent_numeric_oracle_or_HIA_rerun_in_CI_wrapper")
    need(all(ci[name] is False for name in false_keys)
         and ci["full_linux_acceptance"] == "HOLD", "the original CI does not assert this future union")
    need(ci["completed_differential_cases"] == count
         and ci["source_model_export_entries"] == ci["source_model_export_returns"] == 2 * count
         and ci["pre_entry_alias_attempts"] == ci["pre_entry_alias_refusals"] == aliases,
         "original parent and child actual counters agree")
    need(ci["original_full_fixture_inventory"] == FULL_PLAN_ID
         and ci["original_shard_selection"] == identity(packet["selection_raw"])
         and ci["original_model_source_input_count"] == 20
         and ci["original_model_regular_files"] == 25
         and ci["original_model_report"] == identity(packet["model_raw"])
         and ci["original_model_artifacts"] == model_files,
         "original parent binds the complete original model tree and raw report")
    for name in ("original_model_report_not_reserialized", "original_model_modes_observed_and_preserved",
                 "driver_reported_full_trace_readback", "all_source_and_model_artifact_bytes_reread",
                 "original_streams_reread", "original_invocation_receipts_reread"):
        need(ci[name] is True, "original custody receipt: " + name)
    need(ci["artifacts_excluding_ci_report"] ==
         {name: row for name, row in packet["members"].items() if name != "report.json"},
         "all fifty-two original CI artifacts and their modes")
    return model_files


def check_packet_invocation(packet, selection):
    model, ci, index = packet["model"], packet["ci"], packet["shard_index"]
    root = model["source_root"]
    need(root == str(Path(root)) and Path(root).is_absolute(), "canonical original source root")
    expected_output = root + "/" + CI_BINDING["model_output_relative_pattern"].format(index=index)
    declared = {
        "argv": [model["host_python"]["executable"], "-I", "-S", "-B", root + "/" + SHARD_DRIVER,
                 "--root", root, "--output", expected_output, "--shard-index", str(index)],
        "cwd": root, "environment": {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"},
        "timeout_seconds": 2400}
    start = exact_json(packet["invocation_start_raw"])
    result = exact_json(packet["invocation_result_raw"])
    need(start == {
        "schema": "heptakernel.anon-map-shard-model-invocation-start.v1",
        "command": declared, "driver": MODEL_INPUTS[SHARD_DRIVER],
        "process_start_not_yet_observed": True}, "one unchanged declared original invocation")
    need(set(result) == {"schema", "command", "spawn_attempts", "process_starts", "exit_code",
                         "elapsed_seconds", "cleanup_errors", "stdout", "stderr"}
         and result["schema"] == "heptakernel.anon-map-shard-model-invocation-result.v1"
         and result["command"] == declared
         and result["spawn_attempts"] == result["process_starts"] == 1
         and result["exit_code"] == 0 and result["cleanup_errors"] == [],
         "one actual original successful child result, without errors/retries")
    elapsed = result["elapsed_seconds"]
    need(type(elapsed) in (int, float) and 0 <= elapsed < float("inf"),
         "finite original elapsed observation; command timeout remains exactly2400 seconds")
    stdout_id, stderr_id = identity(packet["stdout"]), identity(packet["stderr"])
    need(result["stdout"] == ci["stdout"] == stdout_id
         and result["stderr"] == ci["stderr"] == stderr_id and packet["stderr"] == b"",
         "complete original unchanged child command streams")
    need(ci["command"] == {**declared, "exit_code": 0, "elapsed_seconds": elapsed}
         and ci["invocation_start"] == identity(packet["invocation_start_raw"])
         and ci["invocation_result"] == identity(packet["invocation_result_raw"]),
         "parent receipt binds the same original invocation bytes")
    count = SHARD_COUNTS[index]
    need(packet["stdout"].endswith(b"\n"), "complete original stdout ending")
    rows = [exact_json(line) for line in packet["stdout"].splitlines()]
    completed = list(range(25, count + 1, 25))
    if not completed or completed[-1] != count:
        completed.append(count)
    expected = [{
        "event": "SOURCE_MODEL_SHARD_PROGRESS", "shard_count": 3, "shard_index": index,
        "last_global_ordinal": selection["selected_global_ordinals"][value - 1],
        "completed_differential_cases": value, "original_returns": value, "outlined_returns": value,
        "planned_differential_cases": count, "full_planned_differential_cases": 1190}
        for value in completed]
    expected.append({
        "status": MODEL_STATUS, "shard_index": index, "shard_count": 3,
        "cases": count, "full_planned_cases": 1190, "source_entries": 2 * count,
        "alias_refusals": 6 if index == 0 else 0, "report": identity(packet["model_raw"])})
    need(rows == expected, "all original per-job progress rows and its complete raw-report identity")
    return {"original_command": ci["command"], "source_model_processes": 1,
            "progress_rows": len(completed), "stdout": stdout_id, "stderr": stderr_id,
            "invocation_start": identity(packet["invocation_start_raw"]),
            "invocation_result": identity(packet["invocation_result_raw"]),
            "all_progress_matches_exact_selected_global_ordinals": True}



def merge_original_rows(packets, selections, output):
    """Copy original JSONL bytes in global order; never regenerate a saved row."""
    path = output / "derived-union-trace.jsonl.gz"
    states, streams, permutation, alias_rows = [], [], [], []
    raw_stream = zipped = None
    union_bytes, union_rows = 0, 0
    union_hash = hashlib.sha256()
    for index in range(3):
        states.append({
            "ordinary": 0, "aliases": 0, "source_rows": 0, "bytes": 0,
            "hash": hashlib.sha256(), "phases": Counter(),
            "statuses": {variant: Counter() for variant in VARIANTS},
            "steps": Counter(), "peaks": {variant: 0 for variant in VARIANTS},
            "depths": {variant: 0 for variant in VARIANTS},
            "events": {variant: Counter() for variant in VARIANTS},
            "allocation_bytes": 0, "extra_reads": 0, "persistent": set(), "eof": False})

    def advance(index):
        state, stream = states[index], streams[index]
        while True:
            raw = stream.readline(8 * 1024 * 1024 + 1)
            if not raw:
                state["eof"] = True
                return None
            need(len(raw) <= 8 * 1024 * 1024 and raw.endswith(b"\n") and raw.strip(),
                 "complete bounded original trace row")
            position = state["bytes"]
            state["bytes"] += len(raw)
            state["hash"].update(raw)
            state["source_rows"] += 1
            need(state["bytes"] <= MAX_RAW_TRACE_BYTES, "unchanged per-source raw trace bound")
            row = exact_json(raw)
            provenance = {
                "shard_index": index, "source_row": state["source_rows"],
                "source_uncompressed_offset": position, "original_row_identity": identity(raw)}
            if row["kind"] == "caller_contract_refusal":
                need(index == 0 and state["ordinary"] == SHARD_COUNTS[index]
                     and state["aliases"] < 6, "all aliases occur only after complete shard0")
                alias_row(row, state["aliases"])
                state["aliases"] += 1
                alias_rows.append((raw, provenance))
                continue
            need(row["kind"] == "ordinary_differential" and state["aliases"] == 0
                 and state["ordinary"] < SHARD_COUNTS[index], "only selected ordered original ordinary rows")
            ordinal = selections[index]["selected_global_ordinals"][state["ordinary"]]
            need(type(row["index"]) is int and row["index"] == ordinal,
                 "complete selected global ordinal sequence within each original shard")
            state["ordinary"] += 1
            state["phases"][row["phase"]] += 1
            need(type(row["extra_request_reads"]) is int and row["extra_request_reads"] in (0, 8),
                 "only the declared zero/eight extra request reads")
            state["extra_reads"] += row["extra_request_reads"]
            need(set(row["variants"]) == set(VARIANTS), "both original source variants")
            for variant in VARIANTS:
                observed = row["variants"][variant]
                receipt = observed["source_model"]
                natural(observed["status"], (1 << 32) - 1, "saved source result")
                state["statuses"][variant][str(observed["status"])] += 1
                natural(receipt["steps"], 2000000, "unchanged source step limit")
                natural(receipt["maximum_call_depth"], 32, "unchanged source depth limit")
                state["steps"][variant] += receipt["steps"]
                state["peaks"][variant] = max(state["peaks"][variant], receipt["steps"])
                state["depths"][variant] = max(state["depths"][variant], receipt["maximum_call_depth"])
                for side, field in (("reads", "buffer_byte_reads"), ("writes", "buffer_byte_writes")):
                    need(type(receipt[field]) is dict, "complete original access counters")
                    for value in receipt[field].values():
                        natural(value, MAX_EVENTS_PER_CALL, "saved byte access count")
                    state["events"][variant][side] += sum(receipt[field].values())
                need(len(observed["allocations_before"]) == 3, "three complete saved before allocations")
                for allocation_row in observed["allocations_before"]:
                    state["allocation_bytes"] += len(hex_bytes(
                        allocation_row["allocation_hex"], 4096 + 2 * GUARD, "saved full before allocation"))
                if row["lifetime"] is not None:
                    state["persistent"].add((variant, row["lifetime"]))
            return ordinal, raw, provenance

    def append(raw, provenance, ordinal):
        nonlocal union_bytes, union_rows
        need(union_bytes + len(raw) <= MAX_RAW_TRACE_BYTES,
             "the derived whole-union raw trace retains the original whole-campaign byte bound")
        need(zipped.write(raw) == len(raw), "complete original-row byte copy into derived union")
        union_hash.update(raw)
        union_rows += 1
        permutation.append({
            **provenance, "derived_row": union_rows, "global_ordinal": ordinal,
            "derived_uncompressed_offset": union_bytes})
        union_bytes += len(raw)

    try:
        streams = [gzip.open(packet["trace_path"], "rb") for packet in packets]
        raw_stream = path.open("xb")
        path.chmod(0o600)
        zipped = gzip.GzipFile(filename="", mode="wb", fileobj=raw_stream, compresslevel=6, mtime=0)
        lookahead = [advance(index) for index in range(3)]
        for ordinal in range(1, 1191):
            present = [(row[0], index) for index, row in enumerate(lookahead) if row is not None]
            need(present, "no gap in the complete global ordinary sequence")
            found, index = min(present)
            need(found == ordinal, "one exact global ordinal, with no duplicate or omission")
            _, raw, provenance = lookahead[index]
            append(raw, provenance, ordinal)
            lookahead[index] = advance(index)
        need(all(row is None for row in lookahead) and all(state["eof"] for state in states),
             "all three original gzip streams read through their checked EOF")
        need(len(alias_rows) == 6, "the six original shard0 alias records occur once")
        for raw, provenance in alias_rows:
            append(raw, provenance, None)
        zipped.close()
        zipped = None
        raw_stream.flush()
        raw_stream.close()
        raw_stream = None
    except BaseException as primary:
        for stream in (zipped, raw_stream, *streams):
            if stream is not None:
                try:
                    stream.close()
                except BaseException as cleanup:
                    try:
                        primary.add_note("derived trace close: " + repr(cleanup))
                    except BaseException:
                        pass
        raise
    else:
        for stream in streams:
            stream.close()
    shard_results = []
    for index, state in enumerate(states):
        count, aliases = SHARD_COUNTS[index], 6 if index == 0 else 0
        need(state["ordinary"] == count and state["aliases"] == aliases
             and len(state["persistent"]) == 4, "every selected ordinary case and two whole histories completed")
        replay = {
            "ordinary_differential_cases": count, "contract_refusals": aliases,
            "source_entries_and_returns": 2 * count,
            "extra_request_octet_reads": state["extra_reads"],
            "uncompressed_bytes": state["bytes"], "uncompressed_sha256": state["hash"].hexdigest(),
            "status_counts": {variant: nonzero(state["statuses"][variant]) for variant in VARIANTS},
            "phase_counts": nonzero(state["phases"]), "total_source_steps": dict(state["steps"]),
            "maximum_case_steps": state["peaks"], "maximum_case_depth": state["depths"],
            "persistent_state_allocations": 4, "additional_HIA_calls_during_readback": 0}
        counters = {
            "original_export_attempts": count, "original_export_returns": count,
            "outlined_export_attempts": count, "outlined_export_returns": count,
            "complete_allocation_bytes_compared": state["allocation_bytes"],
            "completed_differential_cases": count, "extra_request_octet_reads": state["extra_reads"]}
        if aliases:
            counters.update(contract_attempts=aliases, contract_refusals=aliases)
        need(replay == packets[index]["model"]["saved_trace_readback"]
             and counters == packets[index]["model"]["counter_totals"],
             "all per-shard actual trace aggregates equal that unchanged original model report")
        shard_results.append({
            "shard_index": index, "trace": without_mode(packets[index]["members"]["model/cases.jsonl.gz"]),
            "independent_saved_trace_aggregates": replay, "independent_saved_counter_totals": counters,
            "independent_journal_byte_event_totals": {
                variant: dict(state["events"][variant]) for variant in VARIANTS},
            "complete_original_rows_read": state["source_rows"]})
    need(union_rows == 1196 and union_bytes == sum(state["bytes"] for state in states),
         "the derived union copies all and only the original three streams")
    permutation_raw = encoded({
        "schema": "heptakernel.anon-map-outlined-derived-union-permutation.v1",
        "derived_not_original_single_run": True, "original_JSON_rows_reserialized": False,
        "global_ordinary_cases": 1190, "alias_rows": 6, "rows": permutation})
    write_verified(output / "derived-union-permutation.json", permutation_raw)
    return path, shard_results, {
        "derived_not_original_single_run": True,
        "compressed_identity": file_identity(path), "uncompressed_bytes": union_bytes,
        "uncompressed_sha256": union_hash.hexdigest(), "rows": union_rows,
        "permutation": identity(permutation_raw), "every_original_row_copied_verbatim": True,
        "three_original_traces_unchanged": True, "complete_gzip_CRC_EOF_checks": 3}



COPIED_DATA_DEFINITIONS = (
    "need", "identity", "exact_json", "encoded", "regular", "safe_path", "file_identity",
    "read_bytes", "inventory", "without_mode", "select_pure_nodes", "arithmetic_namespace",
    "ExpectedCases", "expected_inventory", "text_topology", "positive_counts", "nonzero",
    "check_receipt_arithmetic", "original_guards", "hex_bytes", "allocation", "journal_review",
    "normalized_journal", "alias_row", "review_trace",
)
EXPECTED_CI_SOURCES = {
    "source_review": {
        "path": "validation/anon-map-outlined-source-shards-8180/independent-review.json",
        "identity": {"bytes": 9759,
                     "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4",
                     "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69"}},
    "runner": {
        "path": "tools/check_disk_init_anon_map_outlined_shard_ci.py",
        "identity": {"bytes": 40899,
                     "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726",
                     "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15"}},
    "workflow": {
        "path": ".github/workflows/anon-map-outlined-source-model-shards.yml",
        "identity": {"bytes": 5108,
                     "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c",
                     "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8"}},
}
FIXTURE_SELECTION_ID = {
    "bytes": 5547, "sha256": "8f6378aea4c348376ab7c7dddb492e353b7ad8ed4b6fd6e8797f006e0adce42d",
    "git_blob": "1026192eeab32139d9ae52e286feb80ebccb5cd9",
}


def exact_copied_definition(raw, name):
    text = raw.decode("utf-8")
    matches = list(re.finditer(r"^(?:def|class) " + re.escape(name) + r"(?=[(:])",
                              text, re.MULTILINE))
    need(len(matches) == 1, "one exact top-level copied data definition")
    lines = text[matches[0].start():].splitlines(keepends=True)
    need(lines and lines[0].rstrip().endswith(":"), "original single-line declaration")
    selected = [lines[0]]
    for line in lines[1:]:
        if line.strip() and not line.startswith((" ", "\t")):
            break
        selected.append(line)
    return ("".join(selected).rstrip("\n") + "\n").encode("utf-8")

def bind_copied_data_source(own_raw, legacy_raw):
    need(identity(legacy_raw) == LEGACY_REVIEWER_ID, "complete original reviewed data-only predecessor")
    copied = {}
    for name in COPIED_DATA_DEFINITIONS:
        old = exact_copied_definition(legacy_raw, name)
        current = exact_copied_definition(own_raw, name)
        need(current == old, "unchanged complete original data definition: " + name)
        copied[name] = identity(old)
    return {
        "original_reviewed_source": LEGACY_REVIEWER_ID, "definitions": copied,
        "original_main_or_module_imported": False, "old_single_run_result_fabricated": False,
        "complete_original_definition_bytes_unchanged": True,
    }


def check_combined_totals(replay, counters, event_totals, shard_results, derived):
    summed_counters = Counter()
    summed_phases = Counter()
    summed_status = {variant: Counter() for variant in VARIANTS}
    summed_steps = Counter()
    summed_events = {variant: Counter() for variant in VARIANTS}
    peaks = {variant: 0 for variant in VARIANTS}
    depths = {variant: 0 for variant in VARIANTS}
    summed_reads = raw_bytes = 0
    for row in shard_results:
        one = row["independent_saved_trace_aggregates"]
        summed_counters.update(row["independent_saved_counter_totals"])
        summed_phases.update(one["phase_counts"])
        summed_steps.update(one["total_source_steps"])
        summed_reads += one["extra_request_octet_reads"]
        raw_bytes += one["uncompressed_bytes"]
        for variant in VARIANTS:
            summed_status[variant].update(one["status_counts"][variant])
            summed_events[variant].update(row["independent_journal_byte_event_totals"][variant])
            peaks[variant] = max(peaks[variant], one["maximum_case_steps"][variant])
            depths[variant] = max(depths[variant], one["maximum_case_depth"][variant])
    need(counters == dict(summed_counters)
         and replay["phase_counts"] == nonzero(summed_phases)
         and replay["status_counts"] == {variant: nonzero(summed_status[variant]) for variant in VARIANTS}
         and replay["total_source_steps"] == dict(summed_steps)
         and replay["maximum_case_steps"] == peaks and replay["maximum_case_depth"] == depths
         and event_totals == {variant: dict(summed_events[variant]) for variant in VARIANTS},
         "the independently checked union equals all three exact per-shard actual aggregates")
    need(replay["ordinary_differential_cases"] == 1190 and replay["contract_refusals"] == 6
         and replay["source_entries_and_returns"] == 2380
         and replay["persistent_state_allocations"] == 12
         and replay["extra_request_octet_reads"] == summed_reads
         and replay["uncompressed_bytes"] == raw_bytes == derived["uncompressed_bytes"]
         and replay["uncompressed_sha256"] == derived["uncompressed_sha256"],
         "all original ordinary cases, full lifetime allocations, aliases and raw rows are accounted for")


def static_source_review_binding(sources):
    raw = sources[EXPECTED_CI_SOURCES["source_review"]["path"]]
    review = exact_json(raw)
    need(review["schema"] == "heptakernel.anon-map-outlined-source-shards-independent-review.v1"
         and review["status"] == "STATIC_SOURCE_REVIEW_PASS" and review["blocking_findings"] == [],
         "the fixed reviewed original shard source")
    need({key: review["source"][key] for key in MODEL_INPUTS[SHARD_DRIVER]} == MODEL_INPUTS[SHARD_DRIVER]
         and review["original_driver"] == MODEL_INPUTS[DRIVER]
         and review["source_preservation"]["original_core"] == CORE_GIT
         and review["source_preservation"]["changed_core_primitives_validator_or_alias_preconditions"] is False,
         "the source review binds this unchanged original core, driver and caller contract")
    return identity(raw)



def main():
    # Fail before source/evidence reads, fixture enumeration or output creation.
    try:
        pins, ci_inputs = descriptors()
        need(all(CI_BINDING[role] == row for role, row in EXPECTED_CI_SOURCES.items()),
             "CI binding must select the three exact independently reviewed source identities")
    except BaseException as error:
        print(json.dumps({
            "schema": "heptakernel.anon-map-outlined-saved-shards-data-review.v1",
            "status": "PENDING_BOUND_THREE_SHARD_EVIDENCE",
            "reason": str(error), "source_model_calls": 0, "native_subject_entries": 0,
            "original_evidence_read": False, "outputs_created": False}, sort_keys=True),
            file=sys.stderr, flush=True)
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--evidence-root", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root, evidence_root, output = args.root.resolve(), args.evidence_root.resolve(), args.output.resolve()
    owned_output, retained, packets = False, [], []
    report = {
        "schema": "heptakernel.anon-map-outlined-saved-shards-data-review.v1",
        "status": "STARTED", "source_model_calls": 0, "native_subject_entries": 0,
        "compiler_calls": 0, "linker_calls": 0, "provider_calls": 0, "library_loads": 0,
        "guest_calls": 0, "original_HIA_core_imported_or_executed": False,
        "new_HIA_interpreter_or_validator": False, "runtime_activation": False,
        "original_single_run_qualified": False, "full_linux_acceptance": "HOLD"}
    try:
        need(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
             and not sys.flags.optimize and sys.version_info[:2] == (3, 12),
             "review under Python3.12 -I -S -B without optimization")
        need(root.is_dir() and evidence_root.is_dir() and not output.exists()
             and output != root and not root.is_relative_to(output)
             and not output.is_relative_to(evidence_root) and not evidence_root.is_relative_to(output),
             "fresh derived output separate from the complete original evidence")
        own = Path(__file__).resolve(strict=True)
        need(own == safe_path(root, SELF_PATH).resolve(strict=True), "fixed active reviewer entry location")
        own_raw = read_bytes(own)
        retained.append((own, identity(own_raw), stat.S_IMODE(regular(own).st_mode)))
        legacy_raw = bound_original(root, LEGACY_REVIEWER_PATH, LEGACY_REVIEWER_ID, retained)
        copy_binding = bind_copied_data_source(own_raw, legacy_raw)
        sources = {name: bound_original(root, name, wanted, retained)
                   for name, wanted in ci_inputs.items()}
        need(len(sources) == 23 and sum(len(raw) for raw in sources.values()) == 652970,
             "exact complete fixed twenty-three CI inputs")
        source_review = static_source_review_binding(sources)
        expected_evidence_names = set(pins["api_files"])
        for shard in pins["shards"]:
            prefix = "shard-" + str(shard["shard_index"]) + "/"
            expected_evidence_names.update(prefix + name for name in shard["files"])
            expected_evidence_names.update(prefix + "run/" + name for name in shard["members"])
        initial_evidence_inventory = inventory(evidence_root)
        need(set(initial_evidence_inventory) == expected_evidence_names
             and len(initial_evidence_inventory) == 171,
             "complete three API documents and three closed original evidence trees")
        provenance = completed_provenance(evidence_root, pins, retained)
        for shard in pins["shards"]:
            packets.append(original_packet(evidence_root, shard, ci_inputs, sources, retained))
        first_plan = packets[0]["fixture_inventory_raw"]
        first_selection = packets[0]["fixture_selection_raw"]
        need(identity(first_plan) == FULL_PLAN_ID and identity(first_selection) == FIXTURE_SELECTION_ID,
             "the unchanged whole original plan and original pure-node selection bytes")
        need(all(packet["fixture_inventory_raw"] == first_plan
                 and packet["fixture_selection_raw"] == first_selection for packet in packets),
             "all three original runs used the same complete fixture/RNG plan and selection")
        plan_from_original = exact_json(first_plan)
        selections = independent_partition(plan_from_original)
        topologies = {
            "original": text_topology(sources[OLD_SOURCE]),
            "outlined": text_topology(sources[NEW_SOURCE])}
        invocation_reviews = []
        for index, packet in enumerate(packets):
            check_packet_model(packet, selections[index], sources, topologies)
            invocation_reviews.append(check_packet_invocation(packet, selections[index]))
        # Only the already-reviewed pure Python math nodes execute here.
        # The original model/core/parser/Campaign/driver main are never loaded.
        namespace, fixture_nodes, enumerator_nodes = arithmetic_namespace(sources)
        expected_selection = {
            "source": MODEL_INPUTS[FIXTURE], "constants": list(CONSTANTS),
            "functions": list(PURE_FUNCTIONS), "selected_nodes": fixture_nodes,
            "whole_fixture_module_imported": False, "native_Campaign_selected": False,
            "original_build_helper_imported": False}
        need(exact_json(first_selection) == expected_selection,
             "exact original selected pure arithmetic nodes and serialization")
        expected, mathematical_plan = expected_inventory(namespace)
        need(mathematical_plan == plan_from_original and len(expected.cases) == 1190
             and len(expected.histories) == 6,
             "the complete independent mathematical plan equals all original saved full plans")
        mathematical_plan_raw = (
            json.dumps(mathematical_plan, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        need(mathematical_plan_raw == first_plan,
             "even the complete independent plan bytes equal the immutable original plan")
        output.mkdir(parents=True, mode=0o700)
        owned_output = True
        derived_path, shard_results, derived = merge_original_rows(packets, selections, output)
        replay, counters, event_totals = review_trace(
            derived_path, expected, namespace, topologies)
        check_combined_totals(replay, counters, event_totals, shard_results, derived)
        final_original_readback(retained)
        need(inventory(evidence_root) == initial_evidence_inventory,
             "all original evidence paths, modes and complete bytes remain unchanged")
        derived_inventory = inventory(output)
        need(set(derived_inventory) == {
            "derived-union-trace.jsonl.gz", "derived-union-permutation.json"}
             and without_mode(derived_inventory["derived-union-trace.jsonl.gz"]) ==
             derived["compressed_identity"]
             and without_mode(derived_inventory["derived-union-permutation.json"]) ==
             derived["permutation"], "complete derived artifacts are separately identified")
        report.update({
            "status": "SHARDED_UNION_DATA_REVIEW_PASS", "blocking_findings": [],
            "reviewer_source": identity(own_raw), "actual_evidence_pins": pins,
            "reviewed_CI_binding": CI_BINDING,
            "original_source_review": source_review,
            "original_CI_provenance": provenance,
            "original_reports": [
                {"shard_index": packet["shard_index"],
                 "original_model_report": identity(packet["model_raw"]),
                 "original_CI_report": identity(packet["ci_raw"])}
                for packet in packets],
            "original_invocation_and_stream_reviews": invocation_reviews,
            "original_archive_reviews": [packet["archive_review"] for packet in packets],
            "original_log_transport_reviews": [packet["transport"] for packet in packets],
            "original_evidence_inventory": initial_evidence_inventory,
            "original_evidence_regular_files": 171,
            "original_CI_source_inputs": ci_inputs, "original_CI_source_input_count": 23,
            "original_model_source_input_count": 20,
            "copied_original_data_functions": copy_binding,
            "independent_arithmetic_fixture_nodes": expected_selection,
            "independent_pure_enumerator_nodes": enumerator_nodes,
            "all_original_persistent_histories_unsplit": True,
            "whole_history_assignment": [row["all_history_assignments"] for row in selections][0],
            "selected_global_ordinals": [row["selected_global_ordinals"] for row in selections],
            "original_shards_disjoint_and_complete": True,
            "independent_per_shard_saved_data": shard_results,
            "independent_union_saved_trace_reconstruction": replay,
            "independent_union_saved_counter_totals": counters,
            "independent_union_journal_byte_event_totals": event_totals,
            "derived_union": derived, "derived_artifacts_excluding_review": derived_inventory,
            "original_complete_ordinary_cases": 1190,
            "original_source_model_export_entries": 2380,
            "original_source_model_export_returns": 2380,
            "original_pre_entry_alias_attempts": 6, "original_pre_entry_alias_refusals": 6,
            "three_original_source_model_jobs": 3,
            "full_original_roots_guards_and_lifetime_chains_checked": True,
            "full_original_access_journals_and_only_declared_eight_byte_difference_checked": True,
            "function_block_operation_integer_bookkeeping_checked": True,
            "all_original_files_modes_and_complete_bytes_reread": True,
            "original_model_reports_or_traces_modified_or_reserialized": False,
            "original_fixture_or_RNG_inventory_reduced": False,
            "same_model_step_depth_and_timeout_limits_retained": True,
            "union_saved_data_qualified": True,
            "one_process_complete_model_run_qualified": False,
            "old_timeout_attempt_converted_to_success": False,
            "native_or_full_runtime_qualification_added": False,
            "stack_budget_qualification_added": False,
            "limitations": [
                "This checks saved data from exactly three completed original jobs; it performs no HIA source-model call.",
                "The derived union trace is a documented permutation of original raw rows, never an original single-run artifact.",
                "Every whole persistent history remains inside its original job and its complete saved before/after chain is checked.",
                "Saved allocation identifiers and byte continuity do not independently prove live Python object identity or physical aliasing.",
                "Only pinned original pure mathematical Python fixture/enumerator nodes execute; original core, Machine, parser and driver main never load.",
                "Textual structure and receipt conservation are bookkeeping checks, not a new HIA evaluator or semantic validator.",
                "The original per-job step/depth/timeout limits are unchanged; data aggregation supplies no stronger dynamic scheduling claim.",
                "Official API/log attribution is externally supplied; this offline reader does not independently attest the GitHub service.",
                "Only complete inner archives are acquired and verified here; outer artifact ZIP identities remain API metadata.",
                "Original single-run timeout evidence remains separate and is not converted into a completed campaign.",
                "No compiler, linker, emitted code, provider, physical owner, page table, runtime activation or full Linux acceptance is qualified."
            ]})
        raw = encoded(report)
        write_verified(output / "review.json", raw)
        need(read_bytes(output / "review.json", identity(raw)) == raw,
             "final complete new review receipt readback")
        expected_outputs = {**derived_inventory, "review.json": {**identity(raw), "mode": 0o600}}
        need(inventory(output) == expected_outputs, "all new derived artifact identities and receipt bytes")
        final_original_readback(retained)
        need(inventory(evidence_root) == initial_evidence_inventory,
             "final complete original evidence readback after new receipt")
        print(json.dumps({
            "status": report["status"], "completed_original_shards": 3,
            "original_ordinary_cases": 1190, "original_source_entries": 2380,
            "new_HIA_calls": 0, "review": identity(raw)}, sort_keys=True), flush=True)
        return 0
    except BaseException as error:
        cleanup_errors = []
        if owned_output:
            # Clear an unverified positive receipt before any secondary reads/writes.
            try:
                (output / "review.json").unlink(missing_ok=True)
            except BaseException as cleanup:
                cleanup_errors.append({
                    "stage": "remove_unverified_review",
                    "type": type(cleanup).__name__, "message": str(cleanup)})
        failed = {
            "schema": "heptakernel.anon-map-outlined-saved-shards-data-review.v1",
            "status": "FAILED", "error": {"type": type(error).__name__, "message": str(error)},
            "cleanup_errors": cleanup_errors, "original_evidence_modified": False,
            "source_model_calls": 0, "native_subject_entries": 0, "compiler_calls": 0,
            "linker_calls": 0, "provider_calls": 0, "library_loads": 0, "guest_calls": 0,
            "union_saved_data_qualified": False, "full_linux_acceptance": "HOLD"}
        if owned_output:
            try:
                failed["partial_derived_artifacts"] = inventory(output)
            except BaseException as secondary:
                failed["inventory_error"] = {
                    "type": type(secondary).__name__, "message": str(secondary)}
            try:
                write_verified(output / "FAILED.json", encoded(failed))
            except BaseException as secondary:
                failed["failure_receipt_error"] = {
                    "type": type(secondary).__name__, "message": str(secondary)}
        try:
            print(json.dumps(failed, sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
