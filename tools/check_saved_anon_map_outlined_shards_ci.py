#!/usr/bin/env python3
"""One future pure-data review of three complete original anon-outline shards.

Inactive .py.in source. Every actual-run/reviewer/evidence binding remains None.
The first gate precedes source/evidence byte reads, output creation or any child process.
Only one already-bound ordinary Python saved-data reviewer may run in a later
separately reviewed activation. No HIA model, original driver main, compiler,
linker, emitted entry, provider, library or guest is invoked by this collector.
"""
from __future__ import annotations
import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tarfile
import time

import zlib

ROOT = Path(__file__).resolve().parents[1]
OWN_PATH = "tools/check_saved_anon_map_outlined_shards_ci.py"
WORKFLOW = ".github/workflows/anon-map-outlined-saved-shards-review.yml"
DRIVER = "tools/review_saved_anon_map_outlined_shards.py"
UNBOUND_REVIEWER = "tools/review_saved_anon_map_outlined_shards.py.in"
SOURCE_REVIEW = "validation/anon-map-outlined-saved-shards-review-8180/independent-source-review.json"
LEGACY_REVIEWER = "tools/review_saved_anon_map_outlined_model.py"

# Later changes are separately reviewed exact literals; never runtime rewrites.
ACTUAL_BINDING = json.loads(r'''{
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
BOUND_REVIEWER_ID = json.loads(r'''{
  "bytes": 158862,
  "git_blob": "5b2d98684513a67a19f18af601dad42c018a9800",
  "sha256": "fecd532ded79ec0d1e675bc315060b80a94a24cfbfa23b83b0557a1e3b403b56"
}''')
COMMON_API_PATHS = json.loads(r'''{
  "api-artifacts.json": "validation/anon-map-outlined-source-shards-ci-49991223594/official-artifacts.json",
  "api-jobs.json": "validation/anon-map-outlined-source-shards-ci-49991223594/official-jobs.json",
  "api-run.json": "validation/anon-map-outlined-source-shards-ci-49991223594/official-run.json"
}''')
SHARD_BINDINGS = (
    json.loads(r'''{
  "repository_paths": {
    "archive-manifest.json": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-0/archive-manifest.json",
    "evidence.tar.gz.b64": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-0/evidence.tar.gz.b64",
    "job.log": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-0/job.log"
  },
  "shard_index": 0
}'''),
    json.loads(r'''{
  "repository_paths": {
    "archive-manifest.json": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-1/archive-manifest.json",
    "evidence.tar.gz.b64": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-1/evidence.tar.gz.b64",
    "job.log": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-1/job.log"
  },
  "shard_index": 1
}'''),
    json.loads(r'''{
  "repository_paths": {
    "archive-manifest.json": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-2/archive-manifest.json",
    "evidence.tar.gz.b64": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-2/evidence.tar.gz.b64",
    "job.log": "validation/anon-map-outlined-source-shards-ci-49991223594/shard-2/job.log"
  },
  "shard_index": 2
}'''),
)

ORIGINAL_CI_INPUTS = {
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
  },
  "validation/anon-map-outlined-source-shards-8180/independent-review.json": {
    "bytes": 9759,
    "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4",
    "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69"
  },
  "tools/check_disk_init_anon_map_outlined_shard_ci.py": {
    "bytes": 40899,
    "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726",
    "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15"
  },
  ".github/workflows/anon-map-outlined-source-model-shards.yml": {
    "bytes": 5108,
    "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c",
    "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8"
  }
}
FIXED_INPUTS = {
    **ORIGINAL_CI_INPUTS,
  "tools/review_saved_anon_map_outlined_model.py": {
    "bytes": 59947,
    "sha256": "bd15910cff8242e891bf8fe2f47dca41f9dac7d7eb869a6f9456b77aae05b39a",
    "git_blob": "12e00f03ab37622f75d2eaaf389ea7d04c6009ba"
  },
  "tools/review_saved_anon_map_outlined_shards.py.in": {
    "bytes": 105414,
    "sha256": "40d7a7875cd34fc4e4c909b834918a4c1172621bc9b20ad1001d359e7d62c21b",
    "git_blob": "724b199fbe086177674f746c0cb412fb6087f60a"
  },
  "validation/anon-map-outlined-saved-shards-review-8180/independent-source-review.json": {
    "bytes": 12580,
    "sha256": "857778964e206416f11053d80f8c8123b9fae2070304017d0588b01b2627c245",
    "git_blob": "da78c50a4a99c0186f48410e7d2d8c7cb640084a"
  }
}
EXPECTED_CI_BINDING = {
  "schema": "heptakernel.anon-map-outlined-shards-CI-binding.v1",
  "source_review": {
    "path": "validation/anon-map-outlined-source-shards-8180/independent-review.json",
    "identity": {
      "bytes": 9759,
      "sha256": "695313bd27df05e3e4e8c22d6ada21d2ce9cc0cf062bc6fee591bb74bff945e4",
      "git_blob": "407c5c5d5561e4eafa2d1409d933643747d2fc69"
    }
  },
  "runner": {
    "path": "tools/check_disk_init_anon_map_outlined_shard_ci.py",
    "identity": {
      "bytes": 40899,
      "sha256": "080aee66318022d49733f9df58eaebfbe9ffbe9e3daac14a98e0f2b00d58b726",
      "git_blob": "d8a8c70caf2aff390c4e46f55851196520260b15"
    }
  },
  "workflow": {
    "path": ".github/workflows/anon-map-outlined-source-model-shards.yml",
    "identity": {
      "bytes": 5108,
      "sha256": "4ace4697eb9e76b19c553f3f11784b8f4a26bd78da94336b0e9705cf466f779c",
      "git_blob": "3e441b929ce07ddfd15f30002c1f306ddf558bb8"
    }
  },
  "archive_schema": "heptakernel.anon-map-outlined-source-shard-ci-archive.v1",
  "run_output_relative_pattern": "build/anon-map-outlined-source-model-shard-{index}/run",
  "model_output_relative_pattern": "build/anon-map-outlined-source-model-shard-{index}/run/model"
}
MODEL_SOURCE_PATHS = [
  "compatibility/disk-init-anon-map-outlined-abi.json",
  "compatibility/disk-init-anon-map-outlined-model-plan.json",
  "compatibility/disk-init-anon-map-outlined-source-proof.json",
  "docs/disk-init-anon-map-outlined.md",
  "src/disk_init_anon_map_outlined.hepta",
  "tools/author_disk_init_anon_map_outlined.py",
  "tools/check_disk_init_anon_map_outlined_source_shard.py",
  "tools/check_disk_init_anon_map_outlined_source.py",
  "validation/anon-map-outlined-source-8180/delivery-manifest.json",
  "validation/anon-map-outlined-source-8180/inputs/bootstrap/hia-link-views-candidate-lock.json",
  "validation/anon-map-outlined-source-8180/inputs/compatibility/disk-init-anon-model-abi.json",
  "validation/anon-map-outlined-source-8180/inputs/docs/native-disk-init-anon-model.md",
  "validation/anon-map-outlined-source-8180/inputs/src/disk_init_anon_map.hepta",
  "validation/anon-map-outlined-source-8180/inputs/src/guest_anon_map.hepta",
  "validation/anon-map-outlined-source-8180/inputs/tests/disk_init_anon_model_build_support.py",
  "validation/anon-map-outlined-source-8180/inputs/tests/test_disk_init_anon_model.py",
  "validation/anon-map-outlined-source-8180/inputs/tools/check_mm_policy_source_model.py",
  "validation/anon-map-outlined-source-8180/inputs/tools/generate_hia_selfhost.py",
  "validation/anon-map-outlined-source-8180/structural-mapping.json",
  "validation/anon-map-outlined-source-8180/text-readback.json"
]
MODEL_EXTRA_FILES = {"fixture-selection.json", "fixture-inventory.json",
                     "shard-selection.json", "cases.jsonl.gz", "report.json"}
COMMON_API_NAMES = {"api-run.json", "api-jobs.json", "api-artifacts.json"}
SHARD_FILE_NAMES = {"job.log", "archive-manifest.json", "evidence.tar.gz.b64"}

CHILD_TIMEOUT_SECONDS = 2400
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
# Exact aliases required by the copied original ordinary archive reader.
MAX_EVIDENCE_FILE = MAX_MEMBER_BYTES
MAX_TAR = MAX_ARCHIVE_BYTES
REVIEW_SCHEMA = "heptakernel.anon-map-outlined-saved-shards-data-review.v1"
REVIEW_STATUS = "SHARDED_UNION_DATA_REVIEW_PASS"
CI_SCHEMA = "heptakernel.anon-map-outlined-saved-shards-review-ci.v1"
FILE_MARKER = "HEPTAKERNEL_ANON_UNION_SAVED_REVIEW_FILE_V1"
PART_MARKER = "HEPTAKERNEL_ANON_UNION_SAVED_REVIEW_PART_V1"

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
    manifest = {"schema": "heptakernel.anon-map-outlined-saved-shards-review-ci-archive.v1",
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

def without_mode(row):
    return {key: row[key] for key in ("bytes", "sha256", "git_blob")}

def exact_json(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            need(key not in result, "duplicate JSON key")
            result[key] = value
        return result
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError("nonfinite JSON")))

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

def binding_tables():
    # This function does not read paths, create files or invoke any subprocess.
    need(type(ACTUAL_BINDING) is dict and type(CI_BINDING) is dict
         and type(BOUND_REVIEWER_ID) is dict and type(COMMON_API_PATHS) is dict
         and type(SHARD_BINDINGS) is tuple and len(SHARD_BINDINGS) == 3
         and all(type(row) is dict for row in SHARD_BINDINGS),
         "PENDING: all three successful shard identities and reviewed source bindings are unbound")
    id_spec(BOUND_REVIEWER_ID)
    need(CI_BINDING == EXPECTED_CI_BINDING, "unchanged exact original reviewed three-shard CI")
    pins = ACTUAL_BINDING
    need(set(pins) == {"schema", "run_id", "source_commit", "run_attempt", "api_files", "shards"}
         and pins["schema"] == "heptakernel.anon-map-outlined-shards-actual-pins.v1",
         "closed original three-shard actual descriptor")
    natural(pins["run_id"], (1 << 53) - 1, "actual run id")
    need(pins["run_id"] > 0 and type(pins["run_attempt"]) is int and pins["run_attempt"] == 1,
         "one fixed original run attempt")
    hex_text(pins["source_commit"], 40, "actual original source commit")
    need(type(pins["api_files"]) is dict and set(pins["api_files"]) == COMMON_API_NAMES
         and set(COMMON_API_PATHS) == COMMON_API_NAMES,
         "three complete original API roles and paths")
    compact, expanded = {}, {}
    for name in sorted(COMMON_API_NAMES):
        wanted = id_spec(pins["api_files"][name])
        compact[name] = {"repository_path": relative(COMMON_API_PATHS[name]), "identity": wanted}
        expanded[name] = {**wanted, "mode": 0o600}
    need(type(pins["shards"]) is list and len(pins["shards"]) == 3,
         "three actual shard descriptors")
    model_names = {"inputs/" + name for name in MODEL_SOURCE_PATHS} | MODEL_EXTRA_FILES
    member_names = {"model/" + name for name in model_names}
    member_names |= {"inputs/" + name for name in ORIGINAL_CI_INPUTS}
    member_names |= {"driver.stdout", "driver.stderr", "invocation-start.json",
                     "invocation-result.json", "report.json"}
    need(len(model_names) == 25 and len(member_names) == 53,
         "closed unchanged original per-shard membership")
    jobs, artifacts = set(), set()
    for index, (shard, paths) in enumerate(zip(pins["shards"], SHARD_BINDINGS)):
        need(type(shard) is dict and set(shard) == {
            "shard_index", "job_id", "job_name", "files", "archive",
            "members", "artifact", "model_report", "CI_report"},
            "closed complete original shard descriptor")
        need(type(shard["shard_index"]) is int and shard["shard_index"] == index
             and set(paths) == {"shard_index", "repository_paths"}
             and type(paths["shard_index"]) is int and paths["shard_index"] == index
             and type(paths["repository_paths"]) is dict
             and set(paths["repository_paths"]) == SHARD_FILE_NAMES,
             "exact ordered shard mapping without inferred future paths")
        natural(shard["job_id"], (1 << 53) - 1, "actual original job id")
        need(shard["job_id"] > 0 and shard["job_id"] not in jobs
             and type(shard["job_name"]) is str and shard["job_name"],
             "distinct actual completed jobs")
        jobs.add(shard["job_id"])
        need(type(shard["files"]) is dict and set(shard["files"]) == SHARD_FILE_NAMES,
             "each whole original log, manifest and archive transport")
        prefix = "shard-" + str(index) + "/"
        for name in sorted(SHARD_FILE_NAMES):
            wanted = id_spec(shard["files"][name])
            compact[prefix + name] = {
                "repository_path": relative(paths["repository_paths"][name]), "identity": wanted}
            expanded[prefix + name] = {**wanted, "mode": 0o600}
        for name in ("archive", "model_report", "CI_report"):
            id_spec(shard[name])
        need(type(shard["members"]) is dict and set(shard["members"]) == member_names,
             "all fifty-three exact original members")
        for name, row in sorted(shard["members"].items()):
            relative(name)
            need(type(row) is dict and set(row) == {"bytes", "sha256", "git_blob", "mode"},
                 "whole original member identity and original mode")
            id_spec(without_mode(row))
            natural(row["mode"], 0o777, "original archived mode")
            need(not row["mode"] & 0o111, "original archive has no executable member")
            expanded[prefix + "run/" + name] = dict(row)
        need(without_mode(shard["members"]["model/report.json"]) == shard["model_report"]
             and without_mode(shard["members"]["report.json"]) == shard["CI_report"],
             "actual complete reports are the pinned original member bytes")
        need(sum(row["bytes"] for row in shard["members"].values()) <= MAX_TAR,
             "unchanged per-original-archive payload bound")
        artifact = shard["artifact"]
        need(type(artifact) is dict and set(artifact) == {"id", "name", "size_in_bytes", "digest"},
             "outer ZIP metadata stays separate from verified inner bytes")
        natural(artifact["id"], (1 << 53) - 1, "original artifact id")
        need(artifact["id"] > 0 and artifact["id"] not in artifacts,
             "three distinct original artifact records")
        artifacts.add(artifact["id"])
    need(len(compact) == 12 and len(expanded) == 171
         and len({row["repository_path"] for row in compact.values()}) == 12,
         "twelve distinct compact originals represent all171 complete input files")
    need(sum(row["identity"]["bytes"] for row in compact.values()) <= MAX_ARCHIVE_BYTES,
         "complete compact originals must fit the unchanged parent bound")
    return compact, expanded


def source_inputs(compact_specs):
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "fixed active union-data collector entry")
    need(len(FIXED_INPUTS) == 26 and len(ORIGINAL_CI_INPUTS) == 23,
         "exact fixed known source closure")
    saved = {}
    for relative_name, wanted in sorted(FIXED_INPUTS.items()):
        raw = read(safe_path(ROOT, relative_name))
        need(identity(raw) == wanted, "whole original source: " + relative_name)
        saved[relative_name] = raw
    peer = exact_json(saved[SOURCE_REVIEW])
    need(peer["schema"] == "heptakernel.anon-map-outlined-saved-shards-independent-source-review.v1"
         and peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and peer["blocking_findings"] == []
         and {key: peer["source"][key] for key in FIXED_INPUTS[UNBOUND_REVIEWER]}
             == FIXED_INPUTS[UNBOUND_REVIEWER],
         "positive independent review of the exact unbound whole-function source")
    original = saved[UNBOUND_REVIEWER]
    # Compare an independently supplied frozen source; never write or execute a rewrite.
    expected = original
    for name, value in (("ACTUAL_PINS", ACTUAL_BINDING), ("CI_BINDING", CI_BINDING)):
        before = (name + " = None\n").encode("ascii")
        literal = serialized(value).rstrip(b"\n")
        need(b"'''" not in literal and expected.count(before) == 1,
             "one canonical closed JSON descriptor literal")
        after = name.encode("ascii") + b" = json.loads(r'''" + literal + b"''')\n"
        expected = expected.replace(before, after, 1)
    child_raw = read(safe_path(ROOT, DRIVER))
    need(identity(child_raw) == BOUND_REVIEWER_ID and child_raw == expected,
         "bound child is exactly724b plus its two reviewed JSON data literals")
    saved[DRIVER] = child_raw
    for name in (OWN_PATH, WORKFLOW):
        need(name not in saved, "distinct collector/workflow inputs")
        saved[name] = read(safe_path(ROOT, name))
    need(len(saved) == 29
         and sum(len(saved[name]) for name in ORIGINAL_CI_INPUTS) == 652970,
         "twenty-nine source files including complete original23")
    projected = sum(map(len, saved.values())) + sum(
        row["identity"]["bytes"] for row in compact_specs.values())
    need(projected <= MAX_ARCHIVE_BYTES, "fixed complete source/compact input byte budget")
    compact = {}
    for name, row in sorted(compact_specs.items()):
        raw = read(safe_path(ROOT, row["repository_path"]))
        need(identity(raw) == row["identity"], "whole compact original evidence: " + name)
        compact[name] = raw
    api_run = exact_json(compact["api-run.json"])
    api_jobs = exact_json(compact["api-jobs.json"])
    api_artifacts = exact_json(compact["api-artifacts.json"])
    need(api_run["id"] == ACTUAL_BINDING["run_id"]
         and api_run["head_sha"] == ACTUAL_BINDING["source_commit"]
         and api_run["run_attempt"] == 1 and api_run["event"] == "push"
         and api_run["repository"]["full_name"] == "TrillionniumFoundation/HeptaKernel"
         and api_run["head_branch"] == "codex/hia-shared-vm-8180"
         and api_run["path"] == CI_BINDING["workflow"]["path"]
         and api_run["status"] == "completed" and api_run["conclusion"] == "success",
         "the exact original matrix run is actually complete and successful")
    need(api_jobs["total_count"] == len(api_jobs["jobs"]) == 3
         and {job["id"] for job in api_jobs["jobs"]} ==
             {row["job_id"] for row in ACTUAL_BINDING["shards"]}
         and all(job["status"] == "completed" and job["conclusion"] == "success"
                 and job["run_id"] == ACTUAL_BINDING["run_id"]
                 and job["head_sha"] == ACTUAL_BINDING["source_commit"]
                 for job in api_jobs["jobs"]),
         "all three exact original jobs must already have succeeded")
    need(api_artifacts["total_count"] == len(api_artifacts["artifacts"]) == 3
         and {row["id"] for row in api_artifacts["artifacts"]} ==
             {row["artifact"]["id"] for row in ACTUAL_BINDING["shards"]},
         "all three complete corresponding original artifact metadata records")
    return saved, compact


def original_evidence_inventory(root, expected):
    # A fixed171-file input tree, not an enlargement of the96-file output archive.
    need(root.is_dir() and not root.is_symlink() and len(expected) == 171,
         "exact separate restored original evidence tree")
    names = set()
    for path in sorted(root.rglob("*")):
        need(not path.is_symlink(), "no restored evidence symlink")
        if path.is_dir():
            continue
        names.add(path.relative_to(root).as_posix())
    need(names == set(expected), "all171 restored input paths, with no extra file")
    observed = {}
    for name, wanted in sorted(expected.items()):
        path = safe_path(root, name)
        raw = read(path)
        row = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
        need(row == wanted, "whole restored original byte/mode identity: " + name)
        observed[name] = row
    return observed


def write_original_mode(path, raw, mode):
    # save owns only a newly created path; never remove an existing input.
    created = False
    try:
        save(path, raw)
        created = True
        path.chmod(mode)
        need(read(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode,
             "complete original archived payload and mode")
    except BaseException as error:
        if created:
            remove_created(path, error, "remove only newly restored unverified member")
        raise


def restore_evidence(evidence_root, compact, expected, run):
    need(not evidence_root.exists() and not evidence_root.is_symlink(),
         "fresh separate temporary restoration")
    evidence_root.mkdir(mode=0o700)
    for name, raw in sorted(compact.items()):
        relative(name)
        save(evidence_root / name, raw)
    archives = []
    for index, shard in enumerate(ACTUAL_BINDING["shards"]):
        prefix = "shard-" + str(index) + "/"
        packed = decode_transport(compact[prefix + "evidence.tar.gz.b64"])
        need(identity(packed) == shard["archive"], "whole original archive transport")
        manifest = exact_json(compact[prefix + "archive-manifest.json"])
        need(manifest == {
            "schema": CI_BINDING["archive_schema"], "archive": shard["archive"],
            "members": shard["members"], "all_regular_members_whole_byte_readback": True},
            "the entire original manifest is the exact frozen descriptor")
        members, observation = unpack_archive(packed, shard["members"])
        need(len(members) == 53, "complete original53-member archive")
        for name, raw in sorted(members.items()):
            relative(name)
            write_original_mode(evidence_root / prefix / "run" / name,
                                raw, shard["members"][name]["mode"])
        archives.append({"shard_index": index, **observation})
    observed = original_evidence_inventory(evidence_root, expected)
    receipt = {
        "schema": "heptakernel.anon-map-outlined-original-shards-restoration.v1",
        "status": "COMPLETE_ORIGINAL_BYTES_AND_MODES_RESTORED",
        "original_run_id": ACTUAL_BINDING["run_id"],
        "original_source_commit": ACTUAL_BINDING["source_commit"],
        "temporary_evidence_root": str(evidence_root),
        "original_archives": archives,
        "compact_inputs": {name: identity(raw) for name, raw in sorted(compact.items())},
        "complete_restored_inventory": observed, "restored_input_regular_files": 171,
        "archived_original_payload_copies": 159,
        "transport_and_API_copies": 12,
        "mode_attribution": {
            "original159": "Exact recorded original archive modes.",
            "external12": "Collector-owned0600 byte-exact copies; no earlier API/log filesystem mode is claimed."},
        "temporary159_copies_repeated_in_parent_archive": False,
        "all_original159_payloads_retained_via_complete_three_archive_transports": True,
        "all_restored_bytes_and_modes_reread": True,
        "uncompressed_original_tar_bound_each": MAX_TAR,
        "compact_original_bytes": sum(map(len, compact.values())),
        "restored_original_member_bytes": sum(
            row["bytes"] for shard in ACTUAL_BINDING["shards"] for row in shard["members"].values()),
        "planned_new_archive_regular_files": 50,
        "actual_new_archive_bytes": None, "actual_new_encoded_export_bytes": None,
        "subject_or_source_model_or_reviewer_entries_during_restoration": 0}
    raw = serialized(receipt)
    save(run / "restoration.json", raw)
    need(original_evidence_inventory(evidence_root, expected) == observed,
         "whole restored input tree stays bound after receipt write")
    return raw, observed


def run_union_reviewer(run, report, evidence_root):
    command = [sys.executable, "-I", "-S", "-B", str(ROOT / DRIVER),
               "--root", str(ROOT), "--evidence-root", str(evidence_root),
               "--output", str(run / "review")]
    environment = {"PATH": "", "LC_ALL": "C", "PYTHONHASHSEED": "0"}
    declared = {"argv": command, "cwd": str(ROOT), "environment": environment,
                "timeout_seconds": CHILD_TIMEOUT_SECONDS}
    start_raw = serialized({"schema": "heptakernel.anon-union-saved-review-invocation-start.v1",
                            "command": declared, "driver": BOUND_REVIEWER_ID,
                            "process_start_not_yet_observed": True})
    save(run / "invocation-start.json", start_raw)
    report["command"] = dict(declared)
    stdout_path, stderr_path = run / "driver.stdout", run / "driver.stderr"
    process, problem, copied_stdout_bytes = None, None, 0
    started = time.monotonic()

    def forward_progress():
        nonlocal copied_stdout_bytes
        # Read only the prefix observed on this open descriptor.  The child
        # may append after fstat; final complete-file checks remain unchanged.
        need(not stdout_path.is_symlink(), "progress stdout symlink refused")
        with stdout_path.open("rb") as stream:
            info = os.fstat(stream.fileno())
            need(stat.S_ISREG(info.st_mode) and 0 <= info.st_size <= MAX_MEMBER_BYTES,
                 "bounded regular progress stream")
            raw = stream.read(info.st_size)
            need(len(raw) == info.st_size, "complete observed progress prefix")
        need(len(raw) >= copied_stdout_bytes, "original child stdout truncated")
        suffix = raw[copied_stdout_bytes:]
        if suffix:
            sys.stdout.write(suffix.decode("ascii"))
            sys.stdout.flush()
            copied_stdout_bytes = len(raw)

    try:
        with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
            stdout_path.chmod(0o600)
            stderr_path.chmod(0o600)
            report["saved_reviewer_spawn_attempts"] = 1
            process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                       cwd=ROOT, env=environment, close_fds=True)
            report["saved_reviewer_process_starts"] = 1
            while process.poll() is None:
                remaining = CHILD_TIMEOUT_SECONDS - (time.monotonic() - started)
                if remaining <= 0:
                    raise TimeoutError("the fixed original union data reviewer exceeded its timeout")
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
                    process.kill()
                process.wait(timeout=10)
            except BaseException as cleanup:
                cleanup_errors.append({"operation": "stop/wait original Python child",
                                       "type": type(cleanup).__name__, "message": str(cleanup)})
                if problem is None:
                    problem = cleanup
        result = {"schema": "heptakernel.anon-union-saved-review-invocation-result.v1",
                  "command": declared, "spawn_attempts": report["saved_reviewer_spawn_attempts"],
                  "process_starts": report["saved_reviewer_process_starts"],
                  "exit_code": process.returncode if process is not None else None,
                  "elapsed_seconds": round(time.monotonic() - started, 6),
                  "cleanup_errors": cleanup_errors}
        report["command"]["exit_code"] = result["exit_code"]
        report["command"]["elapsed_seconds"] = result["elapsed_seconds"]
        for name, path in (("stdout", stdout_path), ("stderr", stderr_path)):
            try:
                if path.exists():
                    result[name] = identity(read(path))
                    report[name] = result[name]
            except BaseException as stream_error:
                result[name + "_read_error"] = {"type": type(stream_error).__name__,
                                               "message": str(stream_error)}
                if problem is None:
                    problem = stream_error
        if problem is not None:
            result["error"] = {"type": type(problem).__name__, "message": str(problem)}
        result_raw = serialized(result)
        try:
            save(run / "invocation-result.json", result_raw)
            report["invocation_start"] = identity(start_raw)
            report["invocation_result"] = identity(result_raw)
        except BaseException as receipt_error:
            if problem is None:
                problem = receipt_error
            else:
                try:
                    problem.add_note("invocation receipt: " + repr(receipt_error))
                except BaseException:
                    pass
    if problem is not None:
        raise problem
    need(result["exit_code"] == 0 and report["stderr"]["bytes"] == 0,
         "original saved-data union reviewer must exit zero with empty stderr")
    return start_raw, result_raw


def verify_union_review(run, expected_evidence):
    child = run / "review"
    raw = read(child / "review.json")
    result = exact_json(raw)
    need(result["schema"] == REVIEW_SCHEMA and result["status"] == REVIEW_STATUS
         and result["blocking_findings"] == [], "one complete positive saved-union review")
    need(result["reviewer_source"] == BOUND_REVIEWER_ID
         and result["actual_evidence_pins"] == ACTUAL_BINDING
         and result["reviewed_CI_binding"] == CI_BINDING,
         "the actual child source and both complete frozen descriptors")
    need(result["original_CI_source_inputs"] == ORIGINAL_CI_INPUTS
         and result["original_CI_source_input_count"] == 23
         and result["original_model_source_input_count"] == 20,
         "the unchanged original full source closure")
    need(result["original_evidence_inventory"] == expected_evidence
         and result["original_evidence_regular_files"] == 171,
         "all original171 input byte/mode identities were checked by child")
    expected_reports = [
        {"shard_index": index, "original_model_report": shard["model_report"],
         "original_CI_report": shard["CI_report"]}
        for index, shard in enumerate(ACTUAL_BINDING["shards"])]
    need(result["original_reports"] == expected_reports, "six exact raw original report identities")
    provenance = result["original_CI_provenance"]
    need(provenance["run_id"] == ACTUAL_BINDING["run_id"]
         and provenance["source_commit"] == ACTUAL_BINDING["source_commit"]
         and provenance["run_attempt"] == 1
         and provenance["original_API_identities"] == ACTUAL_BINDING["api_files"]
         and provenance["all_three_jobs_and_required_steps_completed_successfully"] is True,
         "all three successful originals belong to the exact frozen run")
    need(provenance["jobs"] == [
        {"shard_index": index, "job_id": shard["job_id"], "job_name": shard["job_name"],
         "artifact_metadata": shard["artifact"]}
        for index, shard in enumerate(ACTUAL_BINDING["shards"])],
        "actual original job/artifact identities stay separate")
    for key in ("source_model_calls", "native_subject_entries", "compiler_calls",
                "linker_calls", "provider_calls", "library_loads", "guest_calls"):
        need(type(result[key]) is int and result[key] == 0, "zero subject execution: " + key)
    for key in ("original_HIA_core_imported_or_executed", "new_HIA_interpreter_or_validator",
                "runtime_activation", "original_single_run_qualified",
                "one_process_complete_model_run_qualified", "old_timeout_attempt_converted_to_success",
                "native_or_full_runtime_qualification_added", "stack_budget_qualification_added",
                "original_model_reports_or_traces_modified_or_reserialized",
                "original_fixture_or_RNG_inventory_reduced"):
        need(result[key] is False, "no enlarged qualification: " + key)
    need(result["full_linux_acceptance"] == "HOLD", "Linux/runtime boundary stays open")
    for key in ("all_original_persistent_histories_unsplit", "original_shards_disjoint_and_complete",
                "full_original_roots_guards_and_lifetime_chains_checked",
                "full_original_access_journals_and_only_declared_eight_byte_difference_checked",
                "function_block_operation_integer_bookkeeping_checked",
                "all_original_files_modes_and_complete_bytes_reread",
                "same_model_step_depth_and_timeout_limits_retained", "union_saved_data_qualified"):
        need(result[key] is True, "complete positive saved-data relation: " + key)
    need(result["original_complete_ordinary_cases"] == 1190
         and result["original_source_model_export_entries"] == 2380
         and result["original_source_model_export_returns"] == 2380
         and result["original_pre_entry_alias_attempts"] == 6
         and result["original_pre_entry_alias_refusals"] == 6
         and result["three_original_source_model_jobs"] == 3,
         "all recorded original cases, entries and pre-entry refusals remain distinct")
    for key in ("original_invocation_and_stream_reviews", "original_archive_reviews",
                "original_log_transport_reviews", "independent_per_shard_saved_data",
                "selected_global_ordinals"):
        need(type(result[key]) is list and len(result[key]) == 3,
             "complete three-shard observation field: " + key)
    for index, shard in enumerate(ACTUAL_BINDING["shards"]):
        archived = result["original_archive_reviews"][index]
        need(archived["gzip"] == shard["archive"] and archived["regular_members"] == 53
             and archived["regular_member_bytes"] == sum(
                 row["bytes"] for row in shard["members"].values())
             and archived["all_regular_payloads_hashed"] is True
             and archived["gzip_crc_and_isize_checked"] is True,
             "the complete original archive bytes were checked")
        transport = result["original_log_transport_reviews"][index]
        need(transport["files"] == shard["files"]
             and transport["all_four_original_exports_equal_archive_bytes"] is True,
             "complete original log and four exported files were matched")
    derived = result["derived_union"]
    need(derived["derived_not_original_single_run"] is True
         and derived["every_original_row_copied_verbatim"] is True
         and derived["three_original_traces_unchanged"] is True
         and derived["complete_gzip_CRC_EOF_checks"] == 3 and derived["rows"] == 1196,
         "the separately labelled derived raw-row permutation is complete")
    trace_raw = read(child / "derived-union-trace.jsonl.gz")
    permutation_raw = read(child / "derived-union-permutation.json")
    need(identity(trace_raw) == derived["compressed_identity"]
         and identity(permutation_raw) == derived["permutation"],
         "both complete original child output bytes match its checked identities")
    permutation = exact_json(permutation_raw)
    need(permutation["schema"] == "heptakernel.anon-map-outlined-derived-union-permutation.v1"
         and permutation["derived_not_original_single_run"] is True
         and permutation["original_JSON_rows_reserialized"] is False
         and permutation["global_ordinary_cases"] == 1190
         and permutation["alias_rows"] == 6 and len(permutation["rows"]) == 1196,
         "complete provenance list is preserved without reserializing original rows")
    derived_inventory = {
        "derived-union-trace.jsonl.gz": {**identity(trace_raw), "mode": 0o600},
        "derived-union-permutation.json": {**identity(permutation_raw), "mode": 0o600}}
    need(result["derived_artifacts_excluding_review"] == derived_inventory,
         "child's two complete derived artifacts and actual modes")
    observed = inventory(child)
    expected = {**derived_inventory, "review.json": {**identity(raw), "mode": 0o600}}
    need(observed == expected, "exact three full saved-union outputs")
    stdout_raw = read(run / "driver.stdout")
    need(stdout_raw.endswith(b"\n")
         and [exact_json(line) for line in stdout_raw.splitlines()] == [{
             "status": REVIEW_STATUS, "completed_original_shards": 3,
             "original_ordinary_cases": 1190, "original_source_entries": 2380,
             "new_HIA_calls": 0, "review": identity(raw)}],
         "the one actual child final summary binds its exact raw review")
    need(read(child / "review.json") == raw
         and read(child / "derived-union-trace.jsonl.gz") == trace_raw
         and read(child / "derived-union-permutation.json") == permutation_raw,
         "all three original child outputs finally reread")
    return raw, {
        "saved_union_review": identity(raw), "saved_union_artifacts": observed,
        "saved_union_regular_files": 3, "saved_union_receipt_not_reserialized": True,
        "original_reports": expected_reports, "original_evidence_regular_files": 171,
        "original_compact_evidence_files": 12, "original_archived_payloads": 159,
        "complete_saved_original_ordinary_cases": 1190,
        "complete_saved_original_rows": 1196, "original_preentry_alias_refusals": 6,
        "all_original171_bytes_and_modes_checked_by_child": True,
        "derived_union_qualification_performed_by_child": True,
        "original_HIA_or_model_or_fixture_enumeration_in_collector": False,
        "original_single_run_or_native_qualification_added": False}


def ustar_byte_count(rows):
    # Exact ordinary USTAR blocking used by the unchanged archive helper.
    size = 1024 + sum(512 + ((row["bytes"] + 511) // 512) * 512 for row in rows.values())
    return ((size + 10239) // 10240) * 10240


def main():
    # Pending slots stop before CLI-derived data reads, output creation or subprocesses.
    try:
        compact_specs, expected_evidence = binding_tables()
    except BaseException as error:
        try:
            print(json.dumps({
                "status": "HOLD_PENDING_THREE_ORIGINAL_SUCCESSFUL_SHARDS",
                "reason": str(error), "saved_reviewer_process_starts": 0,
                "original_evidence_read": False, "outputs_created": False,
                "source_model_calls": 0, "native_subject_entries": 0},
                sort_keys=True), file=sys.stderr, flush=True)
        except BaseException:
            pass
        return 2
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__ and sys.version_info[:2] == (3, 12),
         "invoke Python3.12 -I -S -B")
    output = args.output.resolve()
    need(output.is_relative_to(ROOT / "build") and not output.exists()
         and not output.is_symlink(), "fresh isolated checkout build output")
    temporary_setting = os.environ.get("RUNNER_TEMP", "")
    need(temporary_setting and Path(temporary_setting).is_absolute(),
         "the explicitly supplied GitHub temporary directory")
    temporary_root = Path(temporary_setting).resolve(strict=True)
    need(temporary_root.is_dir() and not Path(temporary_setting).is_symlink(),
         "regular trusted temporary parent")
    evidence_root = temporary_root / "heptakernel-anon-union-original-evidence"
    need(not evidence_root.exists() and not evidence_root.is_symlink()
         and not evidence_root.is_relative_to(ROOT) and not ROOT.is_relative_to(evidence_root)
         and not evidence_root.is_relative_to(output) and not output.is_relative_to(evidence_root),
         "fresh original-copy tree separate from source and retained outputs")
    output.mkdir(parents=True, mode=0o700)
    run = output / "run"
    run.mkdir(mode=0o700)
    receipt = run / "report.json"
    report = {
        "schema": CI_SCHEMA, "status": "STARTED",
        "repository": os.environ.get("GITHUB_REPOSITORY"),
        "source_commit": os.environ.get("GITHUB_SHA"), "source_ref": os.environ.get("GITHUB_REF"),
        "python_version": sys.version,
        "saved_reviewer_spawn_attempts": 0, "saved_reviewer_process_starts": 0,
        "source_model_process_starts": 0, "original_driver_main_calls": 0,
        "fixture_module_imports": 0, "author_process_starts": 0,
        "compiler_processes": 0, "linker_processes": 0, "native_subject_entries": 0,
        "native_prelink_entries": 0, "provider_entries": 0, "library_loads": 0,
        "guest_entries": 0, "runtime_activation": False, "full_linux_acceptance": "HOLD",
        "original_HIA_or_model_or_fixture_enumeration_in_collector": False,
        "new_HIA_interpreter_or_validator": False,
        "old_timeout_attempt_converted_to_success": False,
        "original_single_process_model_qualified": False,
        "temporary_expanded_original_copies_are_not_repeated_in_parent_archive": True}
    saved, compact = {}, {}
    invocation_raw = restoration_raw = original_review_raw = None
    expected_artifacts = None
    try:
        need(report["repository"] == "TrillionniumFoundation/HeptaKernel"
             and report["source_ref"] == "refs/heads/codex/hia-shared-vm-8180"
             and re.fullmatch(r"[0-9a-f]{40}", report["source_commit"] or ""),
             "fixed repository and development branch")
        saved, compact = source_inputs(compact_specs)
        report["inputs"] = {name: identity(raw) for name, raw in sorted(saved.items())}
        report["source_input_count"] = len(saved)
        report["compact_original_inputs"] = {
            name: identity(raw) for name, raw in sorted(compact.items())}
        report["compact_original_input_count"] = len(compact)
        report["actual_binding"] = ACTUAL_BINDING
        report["original_CI_binding"] = CI_BINDING
        report["complete_initial_original_evidence_inventory"] = expected_evidence
        report["temporary_evidence_root"] = str(evidence_root)
        report["pre_child_byte_plan"] = {
            "source_inputs": sum(map(len, saved.values())),
            "compact_originals": sum(map(len, compact.values())),
            "original53_member_payloads_each": [
                sum(row["bytes"] for row in shard["members"].values())
                for shard in ACTUAL_BINDING["shards"]],
            "original_inner_archives_each": [
                shard["archive"]["bytes"] for shard in ACTUAL_BINDING["shards"]],
            "new_derived_trace_bytes": None, "new_parent_archive_bytes": None,
            "new_total_encoded_log_chars": None,
            "unchanged_parent_member_bound": MAX_MEMBER_BYTES,
            "unchanged_parent_archive_bound": MAX_ARCHIVE_BYTES,
            "unchanged_parent_file_bound": MAX_ARCHIVE_FILES,
            "unchanged_complete_log_export_bound": MAX_LOG_BASE64_CHARS,
            "all_unknown_new_sizes_require_exact_post_child_checks": True}
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        for name, raw in compact.items():
            save(run / "original-evidence" / name, raw)
        restoration_raw, restored = restore_evidence(evidence_root, compact, expected_evidence, run)
        need(restored == expected_evidence, "exact complete restored input set before child")
        report["restoration"] = identity(restoration_raw)
        invocation_raw = run_union_reviewer(run, report, evidence_root)
        original_review_raw, checked = verify_union_review(run, expected_evidence)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "whole source and initial snapshot reread: " + name)
        for name, raw in compact.items():
            need(read(safe_path(ROOT, compact_specs[name]["repository_path"])) == raw
                 == read(run / "original-evidence" / name),
                 "whole compact original and retained copy reread: " + name)
        need(original_evidence_inventory(evidence_root, expected_evidence) == expected_evidence,
             "all171 actual temporary input bytes and modes finally match")
        for name in ("stdout", "stderr"):
            need(identity(read(run / ("driver." + name))) == report[name],
                 "whole actual child stream reread")
        need(read(run / "invocation-start.json") == invocation_raw[0]
             and read(run / "invocation-result.json") == invocation_raw[1]
             and read(run / "restoration.json") == restoration_raw
             and read(run / "review" / "review.json") == original_review_raw,
             "all original new receipts retained without reconstruction")
        expected_artifacts = {
            "review/" + name: dict(row) for name, row in checked["saved_union_artifacts"].items()}
        for name, raw in saved.items():
            expected_artifacts["inputs/" + name] = {**identity(raw), "mode": 0o600}
        for name, raw in compact.items():
            expected_artifacts["original-evidence/" + name] = {**identity(raw), "mode": 0o600}
        for name in ("stdout", "stderr"):
            expected_artifacts["driver." + name] = {**report[name], "mode": 0o600}
        expected_artifacts["invocation-start.json"] = {**identity(invocation_raw[0]), "mode": 0o600}
        expected_artifacts["invocation-result.json"] = {**identity(invocation_raw[1]), "mode": 0o600}
        expected_artifacts["restoration.json"] = {**identity(restoration_raw), "mode": 0o600}
        need(len(expected_artifacts) == 49 and inventory(run) == expected_artifacts,
             "all49 retained artifacts equal their first-read or independently checked original bytes")
        report.update(checked)
        report.update(status="PASS",
                      all_source_and_compact_original_bytes_reread=True,
                      all_restored171_bytes_and_modes_reread=True,
                      original_streams_and_invocation_receipts_reread=True,
                      original_restoration_receipt_reread=True,
                      artifacts_excluding_ci_report=expected_artifacts)
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified union CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup,
                      retained_input_identities={name: identity(raw) for name, raw in saved.items()},
                      retained_compact_identities={name: identity(raw) for name, raw in compact.items()})
        try:
            child_failure = run / "review" / "FAILED.json"
            if child_failure.exists():
                report["original_child_failure"] = identity(read(child_failure))
        except BaseException as secondary:
            report["child_failure_read_error"] = {"type": type(secondary).__name__,
                                                 "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = inventory(run)
        except BaseException as secondary:
            report["partial_inventory_error"] = {"type": type(secondary).__name__,
                                                "message": str(secondary)}
    try:
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        if report["status"] == "PASS":
            need(expected_artifacts is not None, "previously checked complete artifact baseline")
            expected_members = {
                **expected_artifacts, "report.json": {**identity(receipt_raw), "mode": 0o600}}
            need(len(expected_members) == 50
                 and ustar_byte_count(expected_members) <= MAX_ARCHIVE_BYTES,
                 "all50 complete members fit the unchanged actual USTAR archive bound")
        packed, manifest, manifest_raw = archive(run, output)
        if report["status"] == "PASS":
            need(manifest["members"] == expected_members,
                 "all50 archived byte/mode identities equal the original retained baseline")
        named = [("evidence.tar.gz", packed),
                 ("archive-manifest.json", manifest_raw),
                 ("run/report.json", receipt_raw)]
        child_report = run / "review" / "review.json"
        if child_report.exists():
            child_raw = read(child_report)
            if original_review_raw is not None:
                need(child_raw == original_review_raw, "complete original child receipt before export")
            named.append(("run/review/review.json", child_raw))
        # Fail as a whole before printing any marker; do not truncate a record or raise limits.
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw, "all whole exported output bytes finally reread")
        need(inventory(run) == manifest["members"], "all retained originals stable through log export")
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last original source/snapshot byte comparison")
        for name, raw in compact.items():
            need(read(safe_path(ROOT, compact_specs[name]["repository_path"])) == raw
                 == read(run / "original-evidence" / name),
                 "last complete original transport/snapshot byte comparison")
        if restoration_raw is not None:
            need(read(run / "restoration.json") == restoration_raw
                 and original_evidence_inventory(evidence_root, expected_evidence) == expected_evidence,
                 "last full171 temporary original byte/mode comparison")
        print(json.dumps({
            "status": report["status"], "report": identity(receipt_raw), "archive": identity(packed),
            "retained_regular_members": len(manifest["members"]),
            "original_evidence_regular_files": 171 if restoration_raw is not None else None,
            "saved_reviewer_process_starts": report["saved_reviewer_process_starts"],
            "saved_union_review": report.get("saved_union_review"),
            "new_HIA_source_model_calls": 0, "native_subject_entries": 0},
            sort_keys=True), flush=True)
        return 0 if report["status"] == "PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove union CI PASS after incomplete final export")
        failure = {
            "schema": "heptakernel.anon-map-outlined-saved-shards-review-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup,
            "saved_reviewer_spawn_attempts": report["saved_reviewer_spawn_attempts"],
            "saved_reviewer_process_starts": report["saved_reviewer_process_starts"],
            "original_child_review_is_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "all_complete_retained_files_remain_available_for_artifact_upload": True,
            "source_model_process_starts": 0, "native_subject_entries": 0,
            "compiler_processes": 0, "linker_processes": 0}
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
