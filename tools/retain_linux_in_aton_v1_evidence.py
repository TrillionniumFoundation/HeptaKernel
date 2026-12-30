#!/usr/bin/env python3
"""Retain completed Linux in_aton R2 observations as immutable data.

The R1 checked-shift effect omission and actual failed first compilation remain
separate history. No project module is imported or re-executed. Packaging consumes
an exact reviewed plan; the archive reader visits every payload without extraction.
"""
import argparse
import gzip
import hashlib
import io
import json
import lzma
import re
import stat
import sys
import tarfile
from pathlib import Path

SCHEMA = "heptakernel.linux-in-aton-retained-evidence.v1"
PLAN_SCHEMA = "heptakernel.linux-in-aton-retention-plan.v1"
PART_SCHEMA = "heptakernel.linux-in-aton-archive-parts.v1"
PROCESS_SCHEMA = "heptakernel.linux-in-aton-original-process-observations.v1"
PART_BYTES = 5 * 1024 * 1024
WRITE_ROOT = None
BASE = Path("/home/qq/heptakernel-b6dee9659703")
LEGACY_SOURCE = BASE / "in-aton-v1"
C_WORK = BASE / "in-aton-v1-C-preparation-r1"
LEGACY_NATIVE = BASE / "in-aton-v1-native-r1"
SOURCE_WORK = BASE / "in-aton-v2"
WORK = BASE / "in-aton-v2-native-r1"
PIN_PREP = BASE / "in-aton-v2-native-preparation-r1"
REPO = WORK / "repo"
PREP = WORK / "retainer-preparation-r1"
PUBLICATION = WORK / "publication-candidate-r5"
DONOR = PREP / "donor-in4-retainer-v1.py.txt"
DONOR_SHA256 = "4c305b943922cd8290efe1665de34fb3af9efc32f8cd95dad72bf0164fa77230"
RETAINER_PATH = "tools/retain_linux_in_aton_v1_evidence.py"
DOC_PATH = "docs/native-linux-in-aton-v1-native-qualification.md"
ORIGINAL_DOC_PATH = "docs/native-linux-in-aton-v1.md"
VALIDATION = "validation/native-linux-in-aton-v1-20261228"
OWNED = (LEGACY_SOURCE, C_WORK, LEGACY_NATIVE, SOURCE_WORK, WORK, PIN_PREP)
UUID_FIXTURES = (
 BASE / "uuid-guid-v1/build-r1/report.json",
 BASE / "uuid-guid-v1/build-r1/subject.so")
DIAGNOSTIC_FIXTURES = (
 BASE / "string-util-v1/compile-diagnostics-r1/locked-generate_hia_selfhost.py",
 BASE / "string-util-v1/compile-diagnostics-r1/locked-hia_selfhost_names.py")
EXTERNAL = (BASE / "toolchains-v2/profiles/core",
            BASE / "toolchains-v2/profiles/disjoint") + UUID_FIXTURES + DIAGNOSTIC_FIXTURES
READ_ROOTS = OWNED + EXTERNAL + (Path("/usr"),)
EXCLUDED = (PREP, PUBLICATION, WORK / "publication-r1", WORK / "Git-publication-r1")
SOURCE_COMMIT = "16cbef94e89c1f9c881dfe96dee2b122e1c0610a"
C_SOURCE_COMMIT = "a355ed2c0f7ae75e21f5149b9721c44bd1938729"
LEGACY_SOURCE_COMMIT = "1ef759a5c5ca1184709bf79cd417bb8c37d4b401"
HISTORICAL_AUXILIARY_STREAM_GAP = "1a2c4ce3895-49c7-1c3e5"
PUBLIC_SOURCE_FILES = 41
PREPARATION_REPORTS = json.loads("{\n  \"R1-author\": [\n    \"in-aton-v1/author-source-r1.json\",\n    9336,\n    \"b49c1318b1fe2cc09ce47adb54a9db03417b45306a573c46f8f46ea4d874d1f4\"\n  ],\n  \"R1-source\": [\n    \"in-aton-v1/source-eval-r1/report.json\",\n    4137,\n    \"f34b0d31d7613a303b7cdd019b6b74af30f6123968a9bd42cf62574ef4c06364\"\n  ],\n  \"R1-C-source\": [\n    \"in-aton-v1-C-preparation-r1/source-check-r1/report.json\",\n    12850,\n    \"3e5185db0bd63aee35571f590b5976c732f20e3bd31ba060890b3f69c9538b4a\"\n  ],\n  \"R1-synthetic\": [\n    \"in-aton-v1-native-r1/harness-synthetic-preflight-r1.json\",\n    52437,\n    \"263f2460f6081ff80291f0996a170c2b2a7a9c8ec7ddda3e65fd05fba274a8f6\"\n  ],\n  \"R1-failed-build\": [\n    \"in-aton-v1-native-r1/build-r1/report.json\",\n    1823,\n    \"fb1fed16b1bb0a9ecd18cef9602d7ae703a813ac413f3c19f1e56aa99e499aca\"\n  ],\n  \"R1-diagnosis\": [\n    \"in-aton-v1-native-r1/compiler-readonly-diagnosis-by-toolchain-r1/report.json\",\n    8006,\n    \"727c815f6ca38d4efb8faad62cbb03b295b5e3d59aa0fda54f3476685aae4a83\"\n  ],\n  \"author\": [\n    \"in-aton-v2/root-author-check-r1/report.json\",\n    15111,\n    \"a3b4bd0ed600421535042efde55da043b7dba33baab472ce580fa755e66611a2\"\n  ],\n  \"source\": [\n    \"in-aton-v2/source-r1/report.json\",\n    4451,\n    \"0e51ab7e72a26977eac5645fff82eee5e7c8dde5f3e7a645fd19085a02a3323b\"\n  ],\n  \"source-inventory\": [\n    \"in-aton-v2/source-draft-inventory-r1.json\",\n    5836,\n    \"77c237cf84ef8d6feca087fa5b06b3f80af872b73746f1e31b17aa7506ab1ab8\"\n  ],\n  \"saved-source-review\": [\n    \"in-aton-v2/independent-saved-source-review-by-toolchain-r1/report.json\",\n    25572,\n    \"da39eaebaa49302081bec2314865e5c4d994b587e581e22ee129e8b74a3670eb\"\n  ],\n  \"workspace\": [\n    \"in-aton-v2-native-r1/workspace-r1.json\",\n    112168,\n    \"adae373350cdce4d4297c01f671d103f3d4c94c18e07de939ae9aa7cac934475\"\n  ],\n  \"handoff\": [\n    \"in-aton-v2-native-r1/harness-handoff-r2.json\",\n    10294,\n    \"df3804cb5420b700f389823258d3e1ffdb0878f4b40d831dff75edceab2fc8de\"\n  ],\n  \"pin-delta\": [\n    \"in-aton-v2-native-preparation-r1/complete-input-pin-delta-r2.json\",\n    12212,\n    \"03589805386d7807d269a3d3d08e31cb205b918de000324d3bb6e603dfe73f83\"\n  ],\n  \"C-source\": [\n    \"in-aton-v2-native-r1/host-reference-preflight-r1/report.json\",\n    13306,\n    \"adb0853c416178d9974cb4a2d77668f25da913b08562bc682a9d33df13dbe3ca\"\n  ],\n  \"wrong-lineage\": [\n    \"in-aton-v2/preparation-r1/revised-wrong-source-inventory-r1.json\",\n    4960,\n    \"952c5027f9d58e72584fed9afd9fc93c59ea562aa6c15add90577e7b131fe459\"\n  ]\n}")
PREPARATION_RECEIPTS = json.loads("{\n  \"in-aton-v1-C-preparation-r1/provenance/original-byteorder-acquisition-r1.json\": [\n    32566,\n    \"d8c772fc57219dd78b1d2766fc645f7bf4fbf0bf1c724282aca9fad5fd63e8b0\"\n  ],\n  \"in-aton-v1-C-preparation-r1/provenance/original-byteorder-manifest-r1.json\": [\n    3280,\n    \"55e2a812977d9fcecfbcb43ff4f64c37cdb32dfbd3bb0fec06d3359fe6daf880\"\n  ],\n  \"in-aton-v1-C-preparation-r1/provenance/original-reads-acquisition-r1.json\": [\n    74797,\n    \"8d3c4533393b4532dea9252aa6aefb05d72c66cf2138fb788b0bdbcf96068a09\"\n  ],\n  \"in-aton-v1-C-preparation-r1/provenance/source-core-inventory-r1.json\": [\n    4315,\n    \"91f7f94d2d7368f0194bb5330dda89ced3fd679e201e9b0ce0c8eab06cda6946\"\n  ],\n  \"in-aton-v1-C-preparation-r1/provenance/source-evaluation-report-r1.json\": [\n    4137,\n    \"f34b0d31d7613a303b7cdd019b6b74af30f6123968a9bd42cf62574ef4c06364\"\n  ],\n  \"in-aton-v1-C-preparation-r1/terminal-acquisition-r1.json\": [\n    308867,\n    \"3350455c293417a46f54c6deb390671e7171383f56b13261c4b50bd201a3ee09\"\n  ],\n  \"in-aton-v1-native-r1/compiler-readonly-diagnosis-by-toolchain-r1/read-acquisition-r1.json\": [\n    489128,\n    \"293f7f79bcdf91a2e857d5386dcadb33ebbe49810462e74969e54f4919b5868c\"\n  ],\n  \"in-aton-v1-native-r1/compiler-readonly-diagnosis-by-toolchain-r1/terminal-acquisition-r1.json\": [\n    600130,\n    \"e59a5fab1f60732ba6997c70334a61a0c6dfb01b2eba84511989a47aef317a47\"\n  ],\n  \"in-aton-v1-native-r1/independent-memory-reader-review-by-integer-r1/complete-source-read-acquisition-r1.json\": [\n    129151,\n    \"786e7e3b7ee72f0cb25ce13fb000b4d3b116e6f5f12172a3b0f7374835b96275\"\n  ],\n  \"in-aton-v1-native-r1/independent-memory-reader-review-by-integer-r1/terminal-acquisition-r1.json\": [\n    232736,\n    \"a18edd425913c25b3621ffaf37f8cfb6423d9016ca80133c86032d2c04b1d47f\"\n  ],\n  \"in-aton-v1-native-r1/native-harness-preparation-r1/handoff-writer-acquisition-r1.json\": [\n    1094246,\n    \"044a0483cd546fe3169b9a0f375a27d020a4b180a1446399fe3d1eb78415138e\"\n  ],\n  \"in-aton-v1-native-r1/native-harness-preparation-r1/read-acquisition-part-01.json\": [\n    465509,\n    \"4f71516ce281caf994e0d9f9507372cd23ab3b66efb8b23a302c0524ab931bd4\"\n  ],\n  \"in-aton-v1-native-r1/native-harness-preparation-r1/read-acquisition-part-02.json\": [\n    123173,\n    \"76f65daee575b61719e814c42fe7fa9979c57d56d214c34956473c1f440970c3\"\n  ],\n  \"in-aton-v1-native-r1/native-harness-preparation-r1/source-terminal-acquisition-r1.json\": [\n    142952,\n    \"4661964d20ee07ab1c0c9e52b63a18bd609249ea7f88ba1bb4c758c9c3b79c17\"\n  ],\n  \"in-aton-v1-native-r1/native-harness-preparation-r1/synthetic-terminal-acquisition-r1.json\": [\n    31471,\n    \"2e0d5c8931d1a9fd32f4ff041d12b14d0488afdb6c51ad321fde75743fce1657\"\n  ],\n  \"in-aton-v1-native-r1/native-harness-preparation-r1/workspace-terminal-acquisition-r1.json\": [\n    45325,\n    \"93ef63ad60728bdd0f6647f4c76e4cb3e50010781c4a4d699069fc9129e0b396\"\n  ],\n  \"in-aton-v1-native-r1/source-publication-r1/root-publication-acquisition-r1.json\": [\n    284029,\n    \"bdbdc4d4b7fcf26c7e967d540f35c84bd00dd609f17821d1284394b887163c9e\"\n  ],\n  \"in-aton-v1-native-r1/terminal-provenance/root-build-helper-read-acquisition-r1.json\": [\n    44053,\n    \"b2a544fc5338aa078859ba59d852e49080b9f3102999acb85d22e63043e846cf\"\n  ],\n  \"in-aton-v1-native-r1/terminal-provenance/root-first-build-failure-r1.json\": [\n    19613,\n    \"00cf509495d7e97fe454882bca931c7d34edd8635813926ce75a38a78a84d244\"\n  ],\n  \"in-aton-v1-native-r1/terminal-provenance/root-independent-peer-read-acquisition-r1.json\": [\n    56355,\n    \"1c6e53fb9fa01631bf899100831bb7c12bafe507edd8083ab71a444579c69d78\"\n  ],\n  \"in-aton-v1/independent-source-model-review-r1/read-acquisition-r1.json\": [\n    182315,\n    \"b701edcbddc882bdf6d11de6d688bd2bde3d069442f1fe1f0d5d19f2bf1792c3\"\n  ],\n  \"in-aton-v1/independent-source-model-review-r1/terminal-acquisition-r1.json\": [\n    342018,\n    \"97eddaf51a30ec28ed31340d08b13ba71199cf6979362b048c7d8ce3515866da\"\n  ],\n  \"in-aton-v1/terminal-provenance/root-source-publication-acquisition-r1.json\": [\n    285945,\n    \"5df19e253b4dddd17bdd007d7312f2fb520e2e2d3ba3e3c035b26c6d30601879\"\n  ],\n  \"in-aton-v1/terminal-provenance/root-source-stage-acquisition-r1.json\": [\n    267952,\n    \"e9c52d2680ab76b04599439388da26918af0e199b3245b48e299f154a8bc5557\"\n  ],\n  \"in-aton-v2-native-preparation-r1/pin-plan-acquisition-r1.json\": [\n    425567,\n    \"39bc1627f08c35815f343c577eb14451e3c94a67ab39429bb03eb9231561dd28\"\n  ],\n  \"in-aton-v2-native-preparation-r1/snapshot-and-checker-acquisition-r2.json\": [\n    408895,\n    \"b16a5961b9ee95be03b65d9412bb2eaf846afb2390f3f220d12f247c514cc52c\"\n  ],\n  \"in-aton-v2-native-preparation-r1/source-binding-read-acquisition-r2.json\": [\n    171445,\n    \"97180b743c7537658961c911e70bb28775d1425717b3b76ba5bd301fe036d6e9\"\n  ],\n  \"in-aton-v2-native-r1/root-review-r1/complete-source-read-acquisition.json\": [\n    291469,\n    \"d749d24f16e86ea3a4b2fc0e4ce132e024d1248867e51127cd1cd5064ec511cb\"\n  ],\n  \"in-aton-v2-native-r1/terminal-provenance/root-complete-native-report-read-acquisition-r1.json\": [\n    289865,\n    \"cfbf9adfc2a4dc4a136866920883535e5598f729b4bf1ece7a88e8e66b6c18f4\"\n  ],\n  \"in-aton-v2-native-r1/terminal-provenance/root-complete-replay-report-read-acquisition-r1.json\": [\n    256315,\n    \"f25cb31708342af907cfcf5491622bef722dba958580a26828e8bc73df97bea7\"\n  ],\n  \"in-aton-v2-native-r1/terminal-provenance/root-downstream-publication-acquisition-r1.json\": [\n    275079,\n    \"c4604d775cd2ecca9572dd9cadab125af8f7f74d642fdca66be4b4bb2d6381e7\"\n  ],\n  \"in-aton-v2-native-r1/terminal-provenance/root-native-replay-stages-acquisition-r1.json\": [\n    48468,\n    \"0e7a955654a89bd40bb3fed53f9817e1cb93b3a3d22ec12b4d352163f2dad1ef\"\n  ],\n  \"in-aton-v2/independent-saved-source-review-by-toolchain-r1/terminal-and-read-acquisition-r1.json\": [\n    205374,\n    \"0d9f35b24b0f1921855285ddf7e2e7da96413df7bf5bd7dbb20999e861a23062\"\n  ],\n  \"in-aton-v2/preparation-r1/acquisition-index-r1.json\": [\n    1050,\n    \"c32fe01cebaf86a9ea8976151a2e0d37b30d0b2735093fb93a9322d4c18b83a9\"\n  ],\n  \"in-aton-v2/preparation-r1/read-acquisition-r1.json\": [\n    230075,\n    \"3ce751ca9fb2a78ea5a5ac81469fabe8f39c49993d6a992ad209c5ed439c32c0\"\n  ],\n  \"in-aton-v2/preparation-r1/source-snapshot-acquisition-r1.json\": [\n    221083,\n    \"000f5fc0c150e39c5d8ec4b68f1bbb29906f82c9c984fa90e88f0eef6cbbdfe7\"\n  ],\n  \"in-aton-v2/root-review-r1/complete-source-read-acquisition.json\": [\n    225372,\n    \"570e165339a48fa61d720c1ee91507da28506c94c02f5543e7b1a27efe44158a\"\n  ],\n  \"in-aton-v2/source-publication-r1/root-publication-acquisition-r1.json\": [\n    296572,\n    \"2a245b15ebb378788fc065bed734e452fe8f3ee0ee23d67781acdc130f07730f\"\n  ],\n  \"in-aton-v2/terminal-provenance/root-author-source-terminal-acquisition-r1.json\": [\n    35115,\n    \"5d981505d7ea7b711e219e1d98b691638ea5c4efa28130a131a60d4d11ac0102\"\n  ]\n}")
# These are pinned completed observations, never estimated schedules.
OBSERVATIONS = json.loads("{\n  \"reports\": {\n    \"build\": [\n      \"in-aton-v2-native-r1/build-r1/report.json\",\n      7916,\n      \"12449d0eb71bada29e2ed9928e9edcfc5ab57b769ae95a833f13da9c4855197e\"\n    ],\n    \"native\": [\n      \"in-aton-v2-native-r1/native-r1/report.json\",\n      213806,\n      \"496db98b5e4bbefd6d99e4c051b2fe5219e34772e5c72f457870edd72b31d84e\"\n    ],\n    \"replay\": [\n      \"in-aton-v2-native-r1/root-saved-replay-r1/report.json\",\n      189724,\n      \"4e153b2926ef3286e8635440fc26c2d2e6a6f544e08d1ed18168730615175263\"\n    ]\n  },\n  \"receipts\": {},\n  \"required_jobs\": {\n    \"1a2c45f67e7-49c7-1b746\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4609b30-49c7-1b76c\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c467d30e-49c7-1b842\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4703bf6-49c7-1b934\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4800b4d-49c7-1bb25\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c488b3d3-49c7-1bc3e\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c48b8989-49c7-1bc9c\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c490df57-49c7-1bd52\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4990a25-49c7-1bde1\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4a5c05b-49c7-1beda\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4ad2ac5-49c7-1bfa1\": [\n      \"R1-first-subject-compile-failure\",\n      2\n    ],\n    \"1a2c4bed37d-49c7-1c1cb\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4c3f083-49c7-1c282\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4c74d49-49c7-1c2fb\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4cb62a2-49c7-1c38a\": [\n      \"R2-author-once\",\n      0\n    ],\n    \"1a2c4cd0a9b-49c7-1c3b4\": [\n      \"R2-source-interpretation-once\",\n      0\n    ],\n    \"1a2c4d123f2-49c7-1c45a\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4d1ca89-49c7-1c46d\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4d7b9f7-49c7-1c529\": [\n      \"R2-correct-build-once\",\n      0\n    ],\n    \"1a2c4db2994-49c7-1c57a\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ],\n    \"1a2c4db5da1-49c7-1c582\": [\n      \"R2-native-once\",\n      0\n    ],\n    \"1a2c4e10c02-49c7-1c619\": [\n      \"R2-root-public-saved-replay-once\",\n      0\n    ],\n    \"1a2c4e14953-49c7-1c62a\": [\n      \"retained-original-data-or-qualification-stage\",\n      0\n    ]\n  },\n  \"native_counts\": {\n    \"actual_call_events\": 7200,\n    \"actual_native_entry_calls\": 3600,\n    \"between_call_update_events\": 2,\n    \"fixed_zero_upper_word_sum\": 0,\n    \"geometry_calls\": 64,\n    \"incorrect_variant_calls\": 3,\n    \"independent_guarded_allocations\": 2394,\n    \"linux_getter_calls\": 1200,\n    \"linux_original_algorithm_entries\": 1153,\n    \"linux_wrapper_calls\": 1200,\n    \"literal_checks\": 13,\n    \"logical_invalid_shape_calls\": 3,\n    \"ordinary_calls\": 1105,\n    \"protected_calls\": 24,\n    \"reuse_calls\": 4,\n    \"source_catalog_calls\": 1102,\n    \"subject_calls\": 1197,\n    \"total_hia_calls\": 1200\n  },\n  \"replay_counts\": {\n    \"malformed_record_rejections\": 159,\n    \"new_compiler_calls\": 0,\n    \"new_library_loads\": 0,\n    \"new_linux_getter_calls\": 0,\n    \"new_linux_wrapper_calls\": 0,\n    \"new_subject_calls\": 0,\n    \"new_target_child_processes\": 0,\n    \"original_C_dependency_files\": 9,\n    \"saved_actual_call_events\": 7200,\n    \"saved_actual_native_entry_calls\": 3600,\n    \"saved_between_call_update_events\": 2,\n    \"saved_fixed_zero_upper_word_sum\": 0,\n    \"saved_geometry_calls\": 64,\n    \"saved_incorrect_calls\": 3,\n    \"saved_independent_guarded_allocations\": 2394,\n    \"saved_linux_getter_calls\": 1200,\n    \"saved_linux_wrapper_calls\": 1200,\n    \"saved_logical_invalid_shape_calls\": 3,\n    \"saved_ordinary_calls\": 1105,\n    \"saved_original_algorithm_entries\": 1153,\n    \"saved_original_same_allocation_calls\": 4,\n    \"saved_protected_calls\": 24,\n    \"saved_reuse_calls\": 4,\n    \"saved_source_catalog_calls\": 1102,\n    \"saved_total_hia_calls\": 1200,\n    \"static_builds_recomputed\": 4,\n    \"static_export_paths_recomputed\": 4\n  },\n  \"build_stacks\": {\n    \"correct\": {\n      \"native_linux_in_aton_v1\": {\n        \"body_bytes\": 2936,\n        \"required_stack_bytes\": 12928\n      }\n    },\n    \"newline-not-separator\": {\n      \"native_linux_in_aton_v1\": {\n        \"body_bytes\": 2936,\n        \"required_stack_bytes\": 12928\n      }\n    },\n    \"truncate-group-to-octet\": {\n      \"native_linux_in_aton_v1\": {\n        \"body_bytes\": 2936,\n        \"required_stack_bytes\": 12928\n      }\n    },\n    \"unsigned-plain-char\": {\n      \"native_linux_in_aton_v1\": {\n        \"body_bytes\": 2936,\n        \"required_stack_bytes\": 12928\n      }\n    }\n  },\n  \"native_artifacts\": 397,\n  \"replay_inputs\": 515,\n  \"source_revision\": \"04670543f1cf2ab7b5317030ea6f7d5e587c75d8\"\n}")
PREPARATION_RECEIPTS["in-aton-v2-native-r1/terminal-provenance/root-associated-IPv4-archive-reader-acquisition-r1.json"] = [23734, "9fdf58f25f01282d1cb5a0ef821bbd5d0f968cb8aa83df137800477ef50651f5"]
OBSERVATIONS["required_jobs"]["1a2c4e14953-49c7-1c62a"][0] = "associated-IPv4-archive-reader-original-receipt-only"
REPORT_PINS = dict(PREPARATION_REPORTS)
RECEIPT_PINS = dict(PREPARATION_RECEIPTS)
REQUIRED_JOBS = {}

# Unchanged reviewed string-util R2 primitive: execution_guard
def execution_guard(event, arguments):
    if event == "subprocess.Popen" or event.startswith("os.exec") or event.startswith("os.spawn") or event in (
        "os.posix_spawn", "os.system", "os.fork", "os.forkpty", "ctypes.dlopen",
        "ctypes.dlsym", "ctypes.call_function", "ctypes.call_method", "socket.connect"):
        raise PermissionError("This retainer only reads and writes data: " + event)

# Unchanged reviewed helpers R5 primitive: sha

# Unchanged reviewed string-util R2 primitive: sha
def sha(raw):return hashlib.sha256(raw).hexdigest()

# Unchanged reviewed helpers R5 primitive: git

# Unchanged reviewed string-util R2 primitive: git
def git(raw):return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

# Unchanged reviewed helpers R5 primitive: dumps

# Unchanged reviewed string-util R2 primitive: dumps
def dumps(value):return (json.dumps(value,indent=2,sort_keys=True,allow_nan=False)+"\n").encode()

# Unchanged reviewed helpers R5 primitive: strict

# Unchanged reviewed string-util R2 primitive: strict
def strict(raw):
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:raise ValueError("Duplicate key")
            value[key]=item
        return value
    def invalid(value):raise ValueError("Nonfinite JSON")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)

# Unchanged reviewed helpers R5 primitive: raw_regular

# Unchanged reviewed string-util R2 primitive: raw_regular
def raw_regular(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected ordinary independently owned file: "+str(path))
    raw=path.read_bytes()
    after=path.lstat()
    if (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
        raise ValueError("File changed while reading: "+str(path))
    return raw

# Unchanged reviewed helpers R5 primitive: identity

# Unchanged reviewed string-util R2 primitive: identity
def identity(path):
    raw=raw_regular(path)
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw),git_blob=git(raw))

# Unchanged reviewed helpers R5 primitive: save

# Unchanged reviewed string-util R2 primitive: save
def save(path,raw):
    require(WRITE_ROOT is not None,"Data-write root has not been established")
    path=canonical(str(path))
    allowed_path(path,(WRITE_ROOT,))
    path.parent.mkdir(parents=True,exist_ok=True)
    allowed_path(path,(WRITE_ROOT,))
    with path.open("xb") as stream:stream.write(raw)

# Unchanged reviewed helpers R5 primitive: canonical

# Unchanged reviewed string-util R2 primitive: canonical
def canonical(name):
    if type(name) is not str or not name.startswith("/") or name=="/" or "\0" in name:
        raise ValueError("Expected canonical absolute path")
    if any(part in ("",".","..") for part in name[1:].split("/")) or str(Path(name))!=name:
        raise ValueError("Noncanonical path component")
    return Path(name)

# Unchanged reviewed helpers R5 primitive: require

# Unchanged reviewed string-util R2 primitive: require
def require(value,message):
    if not value:raise ValueError(message)

# Unchanged reviewed helpers R5 primitive: allowed_path

# Unchanged reviewed string-util R2 primitive: allowed_path
def allowed_path(path,roots):
    canonical(str(path))
    require(path==path.resolve(),"Symlink in retained path")
    require(any(path.is_relative_to(root) for root in roots),"Path outside explicit evidence roots: "+str(path))

# Unchanged reviewed helpers R5 primitive: verify_tar_bytes

# Unchanged reviewed string-util R2 primitive: verify_tar_bytes
def verify_tar_bytes(raw,original):
    objects=None;manifest=None;seen=set();total=0
    with tarfile.open(fileobj=io.BytesIO(raw),mode="r:xz") as archive:
        for index,member in enumerate(archive):
            require(member.type==tarfile.REGTYPE and member.isfile() and not member.pax_headers,
                    "Nonordinary archive member")
            require(member.name not in seen and member.uid==0 and member.gid==0 and
                    member.mtime==0 and member.mode==0o644,"Archive metadata differs")
            seen.add(member.name)
            if index==0:
                require(member.name=="manifest.json" and 0<member.size<=64*1024*1024,"Invalid first manifest")
                manifest=strict(archive.extractfile(member).read())
                require(manifest["schema"]==SCHEMA,"Wrong archive schema")
                roots=[canonical(name) for name in manifest["owned_roots"]]
                canonical(manifest["original_work_root"]);canonical(manifest["original_repository_root"])
                require(roots and len(set(roots))==len(roots),"Invalid owned roots")
                objects={}
                for name,row in manifest["files"].items():
                    p=canonical(name)
                    require(any(p.is_relative_to(root) for root in roots),"Logical file escapes roots")
                    require(set(row)=={"bytes","sha256","git_blob","object"} and
                            type(row["bytes"]) is int and row["bytes"]>=0,"Invalid file record")
                    require(re.fullmatch("[0-9a-f]{64}",row["sha256"]) and
                            re.fullmatch("[0-9a-f]{40}",row["git_blob"]),"Invalid file identities")
                    require(row["object"]=="objects/"+row["sha256"],"Wrong object name")
                    if row["object"] in objects:require(objects[row["object"]]==row,"Inconsistent shared payload")
                    objects[row["object"]]=row
                for name,row in manifest["system_prerequisites"].items():
                    require(canonical(name).is_relative_to(Path("/usr")) and row["path"]==name and
                            type(row["bytes"]) is int and row["bytes"]>=0 and
                            re.fullmatch("[0-9a-f]{64}",row["sha256"]),"Invalid system prerequisite")
                continue
            require(member.name in objects,"Unexpected archive object")
            row=objects[member.name];require(member.size==row["bytes"],"Wrong member size")
            stream=archive.extractfile(member);h=hashlib.sha256()
            g=hashlib.sha1(b"blob "+str(member.size).encode()+b"\0");size=0
            while True:
                chunk=stream.read(1024*1024)
                if not chunk:break
                h.update(chunk);g.update(chunk);size+=len(chunk)
            require(size==member.size and h.hexdigest()==row["sha256"] and
                    g.hexdigest()==row["git_blob"],"Payload identity differs")
            total+=size
    require(manifest is not None and seen=={"manifest.json",*objects},"Incomplete member set")
    return dict(schema=SCHEMA,status="PASS",archive=original,
                logical_files=len(manifest["files"]),unique_objects=len(objects),
                logical_bytes=sum(row["bytes"] for row in manifest["files"].values()),
                unique_bytes=total,all_members_read=True,extracted_files=0,
                new_target_calls=0,new_compiler_calls=0,qualification=manifest["qualification"])

# Unchanged reviewed helpers R5 primitive: archive_identity

# Unchanged reviewed string-util R2 primitive: archive_identity
def archive_identity(raw):
    return {"logical_name":"evidence.tar.xz","bytes":len(raw),"sha256":sha(raw),"git_blob":git(raw)}

# Unchanged reviewed helpers R5 primitive: verify_archive

# Unchanged reviewed string-util R2 primitive: verify_archive
def verify_archive(path,expected_sha256=None):
    path=canonical(str(Path(path).absolute()))
    raw=raw_regular(path);source=identity(path)
    if path.name=="archive-parts.json":
        descriptor=strict(raw)
        require(set(descriptor)=={"schema","archive","part_bytes","parts","part_count","reassembly"},
                "Unexpected archive descriptor fields")
        require(descriptor["schema"]==PART_SCHEMA and descriptor["part_bytes"]==PART_BYTES and
                descriptor["reassembly"]=="Concatenate parts in index order without modifying any byte.",
                "Wrong archive part format")
        original=descriptor["archive"]
        require(set(original)=={"logical_name","bytes","sha256","git_blob"} and
                original["logical_name"]=="evidence.tar.xz" and type(original["bytes"]) is int and
                0<original["bytes"]<=512*1024*1024 and re.fullmatch("[0-9a-f]{64}",original["sha256"]) and
                re.fullmatch("[0-9a-f]{40}",original["git_blob"]),"Invalid complete archive identity")
        parts=descriptor["parts"]
        require(type(parts) is list and type(descriptor["part_count"]) is int and descriptor["part_count"]==len(parts)==
                (original["bytes"]+PART_BYTES-1)//PART_BYTES,"Wrong archive part count")
        chunks=[];offset=0;part_identities=[]
        for index,row in enumerate(parts):
            require(set(row)=={"index","name","offset","bytes","sha256","git_blob"} and
                    type(row["index"]) is int and row["index"]==index and row["name"]=="evidence.tar.xz.part-%04d"%index and
                    type(row["offset"]) is int and row["offset"]==offset and type(row["bytes"]) is int and
                    row["bytes"]==min(PART_BYTES,original["bytes"]-offset),
                    "Noncanonical archive part order, path or extent")
            target=path.parent/row["name"];allowed_path(target,(path.parent,))
            chunk=raw_regular(target);match_identity(chunk,row,str(target))
            chunks.append(chunk);part_identities.append(identity(target));offset+=len(chunk)
        assembled=b"".join(chunks)
        equal(archive_identity(assembled),original,"Complete reassembled archive differs")
        require(raw_regular(path)==raw,"Archive descriptor changed during reading")
        for row in part_identities:match_identity(raw_regular(Path(row["path"])),row,row["path"])
    else:
        original=archive_identity(raw);assembled=raw;part_identities=[]
        require(len(raw)<=512*1024*1024,"Archive exceeds this bounded reader's format limit")
    if expected_sha256 is not None:require(original["sha256"]==expected_sha256,"Archive SHA differs")
    result=verify_tar_bytes(assembled,original)
    require(identity(path)==source,"Archive source changed during complete member reading")
    result.update(archive_source=source,archive_parts=part_identities,all_parts_read=True)
    return result

# Unchanged reviewed helpers R5 primitive: equal

# Unchanged reviewed string-util R2 primitive: equal
def equal(actual,expected,message):
    require(dumps(actual)==dumps(expected),message)

# Unchanged reviewed helpers R5 primitive: nested_objects

# Unchanged reviewed string-util R2 primitive: nested_objects
def nested_objects(value):
    result=[];seen=set();texts=set()
    def visit(item,depth):
        if depth>40:raise ValueError("Excessively nested process receipt")
        if isinstance(item,str):
            if item in texts or not item.lstrip().startswith(("{","[")):return
            texts.add(item)
            try:decoded=strict(item)
            except (ValueError,TypeError):return
            visit(decoded,depth+1)
        elif isinstance(item,dict):
            if id(item) in seen:return
            seen.add(id(item));result.append(item)
            for child in item.values():visit(child,depth+1)
        elif isinstance(item,list):
            for child in item:visit(child,depth+1)
    visit(value,0);return result

# Unchanged reviewed helpers R5 primitive: assemble_process_channel

# Unchanged reviewed string-util R2 primitive: assemble_process_channel
def assemble_process_channel(reads,channel,size):
    require(type(size) is int and size>=0,"Invalid complete original log size")
    chunks=[]
    for read in reads:
        row=read[channel]
        require(type(row.get("offset")) is int and type(row.get("size")) is int and
                type(row.get("next_offset")) is int and type(row.get("eof")) is bool,
                "Invalid original stream coordinates")
        raw=bytes.fromhex(row["bytes_hex"])
        require(0<=row["offset"]<=row["next_offset"]<=size and
                row["size"]==size and len(raw)==row["next_offset"]-row["offset"] and
                raw.decode("utf-8")==row["text"],
                "Original stream bytes or coordinates differ")
        require(not row["eof"] or row["next_offset"]==size,
                "Original EOF conflicts with complete terminal size")
        chunks.append((row["offset"],raw,row["eof"]))
    require(chunks,"Missing original process stream")
    merged=bytearray()
    for offset,raw,eof in sorted(chunks,key=lambda row:(row[0],-len(row[1]))):
        require(offset<=len(merged),"Gap in original process stream")
        overlap=min(len(raw),len(merged)-offset)
        require(bytes(merged[offset:offset+overlap])==raw[:overlap],
                "Conflicting overlap in original process stream")
        merged.extend(raw[overlap:])
    raw=bytes(merged)
    require(len(raw)==size and any(eof for _,_,eof in chunks),
            "Incomplete original process stream")
    return {"bytes":size,"sha256":sha(raw),"bytes_hex":raw.hex(),"text":raw.decode("utf-8"),
            "assembly":"Contiguous identical-overlap union of original bounded tool reads.",
            "original_read_count":len(chunks)}

# Unchanged reviewed helpers R5 primitive: pointer_part

# Unchanged reviewed string-util R2 primitive: pointer_part
def pointer_part(value):
    return value.replace("~","~0").replace("/","~1")

# Unchanged reviewed helpers R5 primitive: pointer_value

# Unchanged reviewed string-util R2 primitive: pointer_value
def pointer_value(document,pointer):
    require(pointer.startswith("/"),"A fixed nonempty JSON pointer is required")
    current=document
    for part in pointer[1:].split("/"):
        part=part.replace("~1","/").replace("~0","~")
        if isinstance(current,list):
            require(re.fullmatch("0|[1-9][0-9]*",part),"Invalid fixed list index")
            current=current[int(part)]
        else:
            require(isinstance(current,dict) and part in current,"Missing fixed schema field")
            current=current[part]
    return current

# Unchanged reviewed helpers R5 primitive: relative_name

# Unchanged reviewed string-util R2 primitive: relative_name
def relative_name(value):
    require(type(value) is str and value and not value.startswith("/") and
            all(p not in ("",".","..") for p in value.split("/")) and
            str(Path(value))==value,"Noncanonical relative inventory name")
    return value

# Unchanged reviewed helpers R5 primitive: match_identity

# Unchanged reviewed string-util R2 primitive: match_identity
def match_identity(raw, expected, label):
    require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"],
            "Frozen bytes differ: " + label)
    for key in ("git_blob", "computed_git_blob"):
        if key in expected:
            require(git(raw) == expected[key], "Frozen Git identity differs: " + label)

# Unchanged reviewed helpers R5 primitive: file_identity_fields

# Unchanged reviewed string-util R2 primitive: file_identity_fields
def file_identity_fields(value):
    return (isinstance(value, dict) and {"bytes", "sha256"} <= set(value)
            and ("path" in value or "local_path" in value))

# Unchanged reviewed helpers R5 primitive: identities_in_document

# Unchanged reviewed string-util R2 primitive: identities_in_document
def identities_in_document(value, pointer=""):
    if isinstance(value, dict):
        if file_identity_fields(value):
            yield pointer, value
        for name, child in value.items():
            yield from identities_in_document(child, pointer + "/" + pointer_part(name))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from identities_in_document(child, pointer + "/" + str(index))

# Adapted reviewed IPv4 Collection: explicit extracted-file/parent-region bindings.
class Collection:
    """Exact original paths are labels; no relocation or executable loading."""
    def __init__(self):
        self.files = {}
        self.objects = {}
        self.system = {}
        self.references = []
        self.documents = {}

    def add(self, path, expected=None):
        path = canonical(str(path))
        allowed_path(path, READ_ROOTS)
        raw = raw_regular(path)
        if expected is not None:
            match_identity(raw, expected, str(path))
        row = dict(bytes=len(raw), sha256=sha(raw), git_blob=git(raw))
        if path.is_relative_to(Path("/usr")):
            row["path"] = str(path)
            if str(path) in self.system:
                equal(row, self.system[str(path)], "System prerequisite changed")
            self.system[str(path)] = row
            return raw
        row["object"] = "objects/" + row["sha256"]
        if str(path) in self.files:
            equal(row, self.files[str(path)], "Retained original changed: " + str(path))
        if row["object"] in self.objects:
            require(self.objects[row["object"]] == raw, "Digest collision")
        self.files[str(path)] = row
        self.objects[row["object"]] = raw
        return raw

    def document(self, path, expected=None):
        raw = self.add(path, expected)
        value = strict(raw)
        self.documents[str(path)] = value
        return value

    def bind(self, document_path, pointer, record, relative_base=None):
        require(type(record.get("bytes")) is int and record["bytes"] >= 0 and
                type(record.get("sha256")) is str and
                re.fullmatch("[0-9a-f]{64}", record["sha256"]),
                "Invalid declared file identity")
        original_name = record.get("path", record.get("local_path"))
        require(type(original_name) is str, "Missing exact original file name")
        if original_name.startswith("/"):
            path = canonical(original_name)
            mode = "original-absolute-path"
        else:
            require(relative_base is not None, "Unspecified relative record: " + pointer)
            path = relative_base / relative_name(original_name)
            mode = "explicit-document-repository-relative-path"
        retained_region_path = None
        if ("byte_offset" in record and "upstream_path" in record and
                relative_base is not None and
                path.is_relative_to(relative_base/"tests/linux_reference/in_aton_v1_regions")):
            # The offset belongs to the complete parent, not the extracted file.
            retained_region_path = path
            self.add(path, record)
            path = relative_base/"tests/linux_reference/in_aton_v1_locked"/relative_name(record["upstream_path"])
            mode += "-retained-region-with-complete-parent"
        raw = self.add(path)
        if "byte_offset" in record:
            offset = record["byte_offset"]
            require(type(offset) is int and 0 <= offset <= len(raw) and
                    record["bytes"] <= len(raw) - offset, "Invalid declared original region")
            match_identity(raw[offset:offset+record["bytes"]], record, pointer)
            mode += "-exact-byte-region"
        else:
            match_identity(raw, record, pointer)
        binding = dict(document=str(document_path), pointer=pointer,
                       recorded_identity=record, target=str(path), binding=mode)
        if retained_region_path is not None:
            binding["retained_region_path"] = str(retained_region_path)
        self.references.append(binding)
        return raw

    def bind_document(self, path, value, relative_base=None):
        for pointer, row in identities_in_document(value):
            self.bind(path, pointer, row, relative_base)

    def collect_tree(self, directory):
        require(directory.is_dir() and not directory.is_symlink(), "Missing owned root")
        for path in sorted(directory.rglob("*")):
            if any(path == item or path.is_relative_to(item) for item in EXCLUDED):
                continue
            require(not path.is_symlink(), "Symlink in owned evidence")
            if path.is_file():
                self.add(path)

    def stats(self):
        return dict(logical_files=len(self.files),
                    unique_objects=len(self.objects),
                    logical_bytes=sum(v["bytes"] for v in self.files.values()),
                    unique_bytes=sum(len(v) for v in self.objects.values()),
                    system_prerequisites=len(self.system),
                    declared_identity_bindings=len(self.references))

# Unchanged reviewed string-util R2 primitive: exact_counts
def exact_counts(value, counts, label):
    for key, expected in counts.items():
        require(type(value.get(key)) is int and value[key] == expected,
                "Frozen observation count differs: " + label + "/" + key)



def configure_observations():
    require(type(OBSERVATIONS) is dict,
            "Actual root build/native/saved-replay pins have not been frozen; this is a design draft")
    require(set(OBSERVATIONS)=={"reports","receipts","required_jobs","native_counts",
            "replay_counts","build_stacks","native_artifacts","replay_inputs","source_revision"},
            "Unexpected completed-observation lock fields")
    require(set(OBSERVATIONS["reports"])=={"build","native","replay"},
            "Exactly one completed correct build, native run and public saved replay are required")
    for label,row in OBSERVATIONS["reports"].items():
        require(type(row) is list and len(row)==3 and
                type(row[1]) is int and row[1]>0 and re.fullmatch("[0-9a-f]{64}",row[2]),
                "Invalid actual report pin")
        relative_name(row[0]);REPORT_PINS[label]=tuple(row)
    for name,row in OBSERVATIONS["receipts"].items():
        relative_name(name)
        require(type(row) is list and len(row)==2 and type(row[0]) is int and row[0]>0 and
                re.fullmatch("[0-9a-f]{64}",row[1]),"Invalid actual receipt pin")
        RECEIPT_PINS[name]=tuple(row)
    require(OBSERVATIONS["required_jobs"],"Original process linkage is required")
    REQUIRED_JOBS.update({job:tuple(value) for job,value in OBSERVATIONS["required_jobs"].items()})
    require(all(type(job) is str and type(value[0]) is str and type(value[1]) is int
                for job,value in REQUIRED_JOBS.items()),"Invalid original phase expectations")
    require(type(OBSERVATIONS["native_artifacts"]) is int and OBSERVATIONS["native_artifacts"]>0 and
            type(OBSERVATIONS["replay_inputs"]) is int and OBSERVATIONS["replay_inputs"]>0,
            "Completed artifact/read-input counts are missing")

def repository_for_document(path):
    for root in (SOURCE_WORK,LEGACY_SOURCE,C_WORK,LEGACY_NATIVE,WORK):
        if path.is_relative_to(root):
            return root/"repo"
    require(path.is_relative_to(PIN_PREP),"Unexpected report repository")
    return REPO


def bind_primary(collection):
    configure_observations()
    documents={}
    for label,(name,size,digest) in REPORT_PINS.items():
        path=BASE/name
        value=collection.document(path,{"bytes":size,"sha256":digest})
        documents[label]=value
        collection.bind_document(path,value,repository_for_document(path))
    for name,(size,digest) in RECEIPT_PINS.items():
        collection.add(BASE/name,{"bytes":size,"sha256":digest})

    variants=("newline-not-separator","truncate-group-to-octet","unsigned-plain-char")
    author,source=documents["author"],documents["source"]
    require(author["status"]==source["status"]=="PASS_SOURCE_ONLY",
            "The historical source stage must remain source-only")
    exact_counts(author,dict(structural_refusal_count=7,maximum_call_depth=2,
        compiler_calls=0,native_calls=0,original_C_calls=0,guest_calls=0),"R2 author")
    equal(sorted(author["variants"]),sorted(("correct",)+variants),"R2 template set differs")
    new_source=collection.add(SOURCE_WORK/"repo/src/linux_in_aton_v1.hepta",author["source"])
    old_source=collection.add(LEGACY_SOURCE/"repo/src/linux_in_aton_v1.hepta")
    require(old_source.count(b"effects()")==1 and
            new_source==old_source.replace(b"effects()",b"effects(trap)",1),
            "R2 HIA must differ only in the private checked-shift trap declaration")
    require(collection.add(REPO/"src/linux_in_aton_v1.hepta")==new_source,
            "Native source differs from the reviewed R2 source")
    source_counts=dict(total_interpreted_source_calls=1112,ordinary_source_calls=1102,
        logical_invalid_shape_source_calls=3,reused_source_calls=4,incorrect_source_calls=3,
        caller_updates=2,literal_checks=13,source_only_virtual_accesses=9552,
        compiler_calls=0,native_calls=0,original_C_calls=0,subject_library_loads=0,guest_calls=0)
    exact_counts(source,source_counts,"R2 source interpretation")
    require(len(source["inputs"])==11 and source["machine_stack_measured"] is False and
            source["complete_trace_reconstruction"] is True and
            source["readonly_source_preserved"] is True and
            source["bounded_refusal_preserves_source"] is True and
            source["maximum_source_load_bound_checked"] is True and
            source["unchanged_native_stack_budget"]==65536,"Source-only scope differs")
    for name,row in source["inputs"].items():
        collection.add(SOURCE_WORK/"repo"/relative_name(name),row)
    for key in ("R1-author","R1-source"):
        require(documents[key]["status"]=="PASS_SOURCE_ONLY","R1 source-stage status changed")
        exact_counts(documents[key],dict(compiler_calls=0,native_calls=0,original_C_calls=0,
                     guest_calls=0),"historical "+key)
    source_inventory=documents["source-inventory"]
    require(source_inventory["status"]=="SOURCE_BYTES_AND_AST_ONLY" and
            source_inventory["R2_source_commit"] is None and source_inventory["file_count"]==12,
            "Draft source inventory must retain its original pre-publication state")
    require(len(source_inventory["files"])==12,"R2 source inventory count differs")
    for row in source_inventory["files"]:
        name=relative_name(row["repository_path"])
        require(row["local_path"]==str(SOURCE_WORK/"repo"/name),"R2 source path differs")
        raw=collection.add(SOURCE_WORK/"repo"/name,row)
        require(collection.add(REPO/name)==raw,"Copied R2 source differs")
    audit=documents["saved-source-review"]
    require(audit["status"]=="PASS_SAVED_DATA_ONLY" and
            audit["source_program_interpreted"] is False and
            audit["mathematical_return_model_reexecuted"] is False and
            audit["literal_check_function_reexecuted"] is False,
            "Saved-source comparison scope changed")
    exact_counts(audit,dict(complete_before_after_roots_checked_records=1112,
        exact_R2_source_input_count=11,report_metadata_only_checked_literal_count=13,
        new_author_calls=0,new_compiler_calls=0,new_decoder_calls=0,new_interpreter_calls=0,
        new_library_loads=0,new_literal_check_executions=0,new_model_calls=0,
        new_native_calls=0,new_original_C_calls=0),"saved-source audit")
    require(audit["all_9552_R2_load_values_matched_original_root_bytes"] is True and
            audit["all_load_indices_within_saved_declared_and_resident_extent"] is True and
            audit["complete_caller_update_bytes_equal"] is True and audit["zero_saved_stores"] is True and
            audit["R1_to_R2_comparison"]["all_numeric_and_case_and_trace_fields_equal"] is True,
            "Recorded R1/R2 data comparison differs")

    failed=documents["R1-failed-build"]
    require(failed["status"]=="FAIL" and failed["error"]=="AssertionError(('subject', 2, b''))" and
            failed["subject_calls"]==0,"Original first compilation failure changed")
    failure_root=LEGACY_NATIVE/"build-r1"
    require(collection.add(failure_root/"objects/subject.hepta")==old_source,
            "Original failed subject bytes differ")
    for channel in ("stdout","stderr"):
        require(collection.add(failure_root/("objects/subject.compile-0."+channel))==b"",
                "Original first compiler stream was not empty")
    require(not (failure_root/"objects/subject.compile-1.stdout").exists(),
            "R1 history contains an unexpected second subject attempt")

    synthetic=documents["R1-synthetic"]
    require(synthetic["status"]=="PASS_PURE_SYNTHETIC_PREFLIGHT" and
            synthetic["actual_native_evidence_created"] is False,"Historical synthetic scope differs")
    exact_counts(synthetic,dict(ordinary_records=1105,source_catalog_records=1102,
        invalid_shape_records=3,geometry_records=64,reuse_records=4,
        protected_specification_records=24,incorrect_records=3,rejection_controls=159,
        source_inputs_count=87,same_allocation_update_events=2,
        compiler_calls=0,C_compiler_calls=0,native_calls=0,original_C_calls=0,
        target_library_loads=0,protected_children=0,actual_mapping_calls=0,
        actual_guard_page_calls=0,static_decoder_processes=0,component_author_calls=0,
        source_interpreter_calls=0),"R1 synthetic preflight")
    borrowed=synthetic["borrowed_inert_files"]
    equal([r["path"] for r in borrowed],[str(p) for p in UUID_FIXTURES],
          "Only the exact two inert UUID fixtures may be retained")
    inert_report=strict(collection.add(UUID_FIXTURES[0],borrowed[0]))
    inert_library=collection.add(UUID_FIXTURES[1],borrowed[1])
    require(inert_report["library"]["path"]==str(UUID_FIXTURES[1]),"Inert ELF path differs")
    match_identity(inert_library,inert_report["library"],"Inert old ELF bytes")
    # No other path recorded inside this historical UUID report is traversed.

    workspace=documents["workspace"];handoff=documents["handoff"];delta=documents["pin-delta"]
    require(workspace["status"]==delta["status"]=="SOURCE_BYTES_AST_AND_IDENTITY_ONLY" and
            handoff["status"]=="READY_FOR_ROOT_DIFF_REVIEW",
            "R2 pin preparation must retain its original pending-execution status")
    for value in (workspace,handoff,delta):
        require(value["source_commit"]==SOURCE_COMMIT,"R2 source commit differs")
    exact_counts(workspace,dict(total_files=89,unchanged_files=76,changed_existing_files=12,
        added_files=1,exact_original_runtime_files_rechecked=87,
        exact_original_workspace_files_rechecked=88,expected_runtime_input_count=88,
        compiler_calls=0,native_calls=0,original_C_calls=0,author_calls=0,
        model_calls=0,source_interpreter_calls=0,library_loads=0,decoder_calls=0),"R2 snapshot")
    require(workspace["actual_dynamic_runtime_closure_evaluation"] is False and
            workspace["C_inputs_unchanged"] is True and workspace["C_flags_unchanged"] is True and
            workspace["memory_reader_Make_unchanged"] is True and
            workspace["original_failed_build_unchanged"] is True and
            workspace["public_ABI_only_source_identity_changed"] is True,
            "R2 snapshot relationship changed")
    require(handoff["actual_new_runtime_closure_import_executed"] is False and
            handoff["memory_reader_Make_byte_unchanged"] is True and
            handoff["original_R1_failed_build_unchanged"] is True and
            handoff["C_implementation_donor_commit"]==C_SOURCE_COMMIT,
            "Historical handoff must not be relabeled as a new synthetic execution")
    require(len(workspace["files"])==89 and len(workspace["expected_runtime_inputs"])==88,
            "Complete R2 snapshot differs")
    for row in workspace["files"]:
        name=relative_name(row["repository_path"])
        require(row["path"]==str(REPO/name),"Snapshot path differs")
        collection.add(REPO/name,row)
    for name,row in synthetic["source_inputs"].items():
        require(row["path"]==str(LEGACY_NATIVE/"repo"/relative_name(name)),
                "R1 synthetic input root differs")
        collection.add(LEGACY_NATIVE/"repo"/name,row)
    old_abi=strict(collection.add(LEGACY_NATIVE/"repo/compatibility/native-linux-in-aton-v1-abi.json"))
    new_abi=strict(collection.add(REPO/"compatibility/native-linux-in-aton-v1-abi.json"))
    old_abi["source_sha256"]=new_abi["source_sha256"]
    equal(old_abi,new_abi,"Public ABI changed beyond the exact R2 source identity")
    for variant in variants:
        relative="tests/fixtures/linux_in_aton_v1/native-incorrect/"+variant+".hepta"
        before=collection.add(LEGACY_NATIVE/"repo"/relative)
        after=collection.add(REPO/relative)
        require(before.count(b"effects()")==1 and
                after==before.replace(b"effects()",b"effects(trap)",1),
                "Incorrect fixture changed beyond the checked-shift effect fix")
        require(collection.add(SOURCE_WORK/"source-r1"/(variant+".hepta"))==after,
                "R2 source-stage incorrect fixture differs")

    c_source=documents["C-source"]
    require(c_source["status"]=="PASS_SOURCE_ONLY" and
            c_source["actual_C_ELF_observed"] is False and c_source["actual_C_depfile_observed"] is False,
            "C preparation is not an executed native stage")
    exact_counts(c_source,dict(prospective_C_dependency_count=9,complete_original_parents=10,
        exact_regions=7,environment_shims=1,inspected_only_originals=4,whole_originals_compiled=0,
        C_compiler_calls=0,compiler_calls=0,native_calls=0,original_C_calls=0,
        guest_calls=0,source_interpreter_calls=0,subject_library_loads=0),"R2 C source pins")
    require(c_source["source_commit"]==SOURCE_COMMIT,"C source pin commit differs")

    build,native,replay=documents["build"],documents["native"],documents["replay"]
    require(build["status"]=="COMPILED" and native["status"]==replay["status"]=="PASS",
            "Completed qualification status differs")
    exact_counts(build,dict(subject_compiler_invocations=2,gate_compiler_invocations=1,
        subject_calls=0,subject_library_loads=0,guest_executions=0),"correct build")
    require(build["prelink"]["code"]==0 and len(build["stack"])==1,
            "Original prelink/export admission differs")
    equal(build["stack"],OBSERVATIONS["build_stacks"]["correct"],"Correct stack record differs")
    require(all(v["required_stack_bytes"]==3*(v["body_bytes"]+8)+4096 and
                v["required_stack_bytes"]<=65536 for v in build["stack"].values()),
            "Original 65536-byte stack policy changed or failed")
    exact_counts(native,OBSERVATIONS["native_counts"],"actual native")
    exact_counts(replay,OBSERVATIONS["replay_counts"],"actual public saved replay")
    require(len(native["inputs"])==88 and len(native["artifacts"])==397 and
            len(replay["read_inputs"])==515 and len(native["controls"])==3,
            "Actual input/artifact inventory differs")
    require(native["correct_build_reused"] is True,"Correct build was not explicitly reused")
    require(native["build_report"]["path"]==str(BASE/REPORT_PINS["build"][0]) and
            native["build_report"]["sha256"]==REPORT_PINS["build"][2],"Correct build binding differs")
    equal(sorted(native["inputs"]),sorted(workspace["expected_runtime_inputs"]),
          "Actual R2 input membership differs from the frozen pin snapshot")
    for name,row in native["inputs"].items():
        require(row["path"]==str(REPO/relative_name(name)),"Native source path differs")
        raw=collection.add(REPO/name,row)
        match_identity(raw,workspace["expected_runtime_inputs"][name],"R2 expected native input")
        require(collection.add(WORK/"native-r1/source-inputs"/name)==raw,
                "Complete native input snapshot differs")
    for name,row in native["artifacts"].items():
        require(row["path"]==str(WORK/"native-r1"/relative_name(name)),"Native artifact path remapping")
    for name,row in replay["read_inputs"].items():
        require(row["path"]==name,"Replay read path remapping")
        collection.add(canonical(name),row)
    require(replay["input"]["path"]==str(WORK/"native-r1/report.json") and
            replay["input"]["sha256"]==REPORT_PINS["native"][2],"Replay input differs")
    guard=replay["execution_guard"]
    require(len(guard["decoder_inputs"])==len(guard["decoder_processes"])==
            len(guard["decoder_posix_spawns"])==4 and len(guard["blocked_execution_probes"])==4,
            "Actual four decoder/pair/probe records differ")
    for key in ("new_compiler_calls","new_library_loads","new_subject_calls",
                "new_linux_wrapper_calls","new_linux_getter_calls","new_target_child_processes"):
        require(type(replay[key]) is int and replay[key]==0,"Replay executed a prohibited new target")
    equal([row["variant"] for row in native["controls"]],list(variants),"Incorrect variant order differs")
    for control in native["controls"]:
        path=canonical(control["build"]["path"])
        wrong=collection.document(path,control["build"])
        collection.bind_document(path,wrong,REPO)
        require(wrong["status"]=="COMPILED" and len(wrong["stack"])==1,"Incorrect build admission differs")
        exact_counts(wrong,dict(subject_compiler_invocations=2,gate_compiler_invocations=1,
            subject_calls=0,subject_library_loads=0,guest_executions=0),"incorrect build")
        equal(wrong["stack"],OBSERVATIONS["build_stacks"][control["variant"]],
              "Incorrect stack record differs")
        require(all(v["required_stack_bytes"]==3*(v["body_bytes"]+8)+4096 and
                    v["required_stack_bytes"]<=65536 for v in wrong["stack"].values()),
                "Incorrect build changed or exceeded original stack policy")
        equal(wrong["source"],control["source"],"Incorrect build source differs")
        require(collection.add(canonical(control["source"]["path"]),control["source"])==
                collection.add(REPO/"tests/fixtures/linux_in_aton_v1/native-incorrect"/
                               (control["variant"]+".hepta")),"Actual incorrect source differs")

    reference=native["linux_reference"]
    require(reference["status"]=="PASS" and reference["exit_code"]==0,
            "Actual C reference was not completed")
    require(reference["dependency_manifest"]["resolved_count"]==9 and len(reference["files"])==9,
            "Actual C dependency closure differs")
    host_path=REPO/"compatibility/native-linux-in-aton-v1-host-reference-lock.json"
    host=collection.document(host_path)
    collection.bind_document(host_path,host,REPO)
    equal(reference["dependency_manifest"]["relative_inputs"],host["required_actual_C_dependency_files"],
          "Actual nine-file C dependency membership differs")
    equal(sorted(reference["files"]),host["required_actual_C_dependency_files"],"C compiled file set differs")
    equal(host["required_public_exports"],["reference_linux_in_aton_v1",
        "reference_linux_in_aton_observations_v1"],"C export contract differs")
    equal(host["required_undefined_symbols"],[],"C undefined imports are forbidden")
    for name,row in reference["files"].items():
        original=collection.add(REPO/relative_name(name))
        require(collection.add(canonical(row["path"]),row)==original,
                "Actual C input differs from its frozen original")
        require(collection.add(LEGACY_NATIVE/"repo"/name)==original,
                "R2 changed an original C compilation input")
    require(len(host["compiled_regions"])==7 and len(host["files"])==10 and
            host["whole_original_headers_compiled"] is False and
            host["whole_original_translation_units_compiled"] is False,
            "Exact C region/whole-source distinction differs")
    require(host["source_module"]["commit"]==SOURCE_COMMIT and
            len(host["source_module"]["required_files"])==11,"C source binding differs")
    parents={row["upstream_path"]:row for row in host["files"]}
    for row in host["compiled_regions"]:
        parent=parents[row["upstream_path"]]
        parent_raw=collection.add(REPO/relative_name(parent["local_path"]),parent)
        region_raw=collection.add(REPO/relative_name(row["local_path"]),row)
        offset=row["byte_offset"]
        require(type(offset) is int and 0<=offset<=len(parent_raw) and
                row["bytes"]<=len(parent_raw)-offset and
                parent_raw[offset:offset+row["bytes"]]==region_raw,
                "Compiled original region differs from complete fixed parent")

    protected=native["protected"]["summary"]
    exact_counts(protected,dict(child_processes=24,calls=24,actual_allocations=48,
        admitted_resident_owned_calls=12,original_entries=12,
        resident_owned_rejection_calls=6,raw_abi_empty_no_access_calls=2,
        raw_abi_shape_no_access_calls=4,null_pointer_no_access_calls=2,
        new_target_library_loads=0,inaccessible_guard_bytes_claimed=0,
        accessible_page_bytes_recorded_before=196608,accessible_page_bytes_recorded_after=196608),
        "actual protected children")
    equal(protected["access_categories"],{"empty-no-access":2,"required-byte-readonly-refusal":6,
          "resident-readonly":12,"shape-no-access":4},"Protected category schedule differs")
    require(len(native["protected"]["records"])==24,"Protected child inventory differs")
    scope=native["scope"]
    for key in ("original_signed_plain_char","full_group_OR_without_octet_mask",
                "no_whole_view_NUL_prescan","fourth_separator_requires_no_following_byte",
                "source_roots_readonly","serial_wrapper_getter_pairing",
                "wrapper_entry_counter_volatile","upper_word_is_fixed_zero"):
        require(scope[key] is True,"Actual contract changed: "+key)
    for key in ("individual_machine_loads_or_stores_observed","default_runtime_adopted",
                "networking_stack_qualified","original_kernel_tests_executed",
                "physical_memory_operations","warning_request_counter_present"):
        require(scope[key] is False,"Scope was enlarged: "+key)
    require(scope["full_linux_acceptance"]=="HOLD","Full Linux scope changed")

    summary=dict(
        scope="Identity-bound retention of completed in_aton R2 observations; no qualification re-execution.",
        native=OBSERVATIONS["native_counts"],root_public_saved_replay=OBSERVATIONS["replay_counts"],
        native_source_inputs=88,original_native_artifacts=397,original_replay_read_inputs=515,
        source_campaign=source_counts,
        R1_history=dict(original_source_commit=LEGACY_SOURCE_COMMIT,
            synthetic_inputs=87,synthetic_records=dict(ordinary=1105,geometry=64,reuse=4,
                protected_specifications=24,incorrect=3,malformed_refusals=159),
            original_compile_job="1a2c4ad2ac5-49c7-1bfa1",
            observed_wrapper_exit=2,observed_first_subject_compiler_exit=2,
            compiler_stdout_bytes=0,compiler_stderr_bytes=0,
            subject_compiler_attempts=1,core_gate_compiler_attempts=0,target_calls=0,
            internal_65_is_only_static_contract_inference=True,
            failed_build_report_sha256=REPORT_PINS["R1-failed-build"][2],
            old_source_and_qualification_files_preserved=True),
        R2_change=dict(source_only_private_effect_declaration="effects() -> effects(trap)",
            numeric_HIA_body_unchanged=True,source_instructions=75,source_blocks=14,
            source_functions=2,author_refusals=7,
            current_snapshot_files=89,unchanged_snapshot_files=76,changed_snapshot_files=12,
            added_effect_fixture=1,current_runtime_inputs=88,
            new_synthetic_campaign_executed=False,
            historical_87_input_synthetic_not_relabelled=True,
            unchanged_C_input_files=9,unchanged_memory_reader_Make=True,
            source_journal_independent_audit=dict(records=1112,loads=9552,stores=0,
                caller_updates=2,ignored_object_ID_occurrences=4,
                ignored_source_SHA_fields_in_journal=0,mathematical_model_rerun=False)),
        C_reference=dict(actual_dependency_files=9,dynamic_exports=2,undefined_imports=0,
            exact_original_regions=7,complete_original_parents=10,
            complete_original_headers_compiled=0,complete_original_units_compiled=0,
            upper_word_fixed_zero=True,actual_warning_counter=False,volatile_entry_marker=True,
            signed_plain_char=True,group_arithmetic="Modulo 2^32, full group OR without octet mask.",
            byteorder="Fixed little-endian htonl macro chain using original builtin-bswap branch.",
            source_storage="Actual stable caller root, read-only; admission checks only required bytes.",
            machine_intermediate_accesses_observed=False),
        original_static_qualification=dict(builds=4,export_paths=4,stack_policy_bytes=65536,
            subject_compiles=8,gate_compiles=4,stack_records=OBSERVATIONS["build_stacks"]),
        original_replay_execution=dict(static_decoder_processes=4,paired_posix_spawns=4,
            blocked_execution_probes=4,new_target_children=0,additional_producer_replay=False),
        original_protected_children=protected,
        retention_preparation_history=dict(first_data_preflight_job="1a2c517f139-49c7-1cd34",
            first_data_preflight_exit=1,first_data_preflight_stdout_bytes=0,
            first_data_preflight_stderr_bytes=2345,first_attempt_produced_frozen_plan=False,
            first_retainer_sha256="316080a26498462d20071f50ed756362b1aee017d82ea76c02d6df1d9c4b1524",
            first_retainer_backup=str(PREP/"retainer-source-r1.py"),
            first_document_backup=str(PREP/"native-qualification-doc-r1.md"),
            correction="Permit only the two exact fixed compiler-source files named in the R1 diagnosis.",
            original_qualification_unchanged=True),
        associated_original_IPv4_process=dict(job="1a2c4e14953-49c7-1c62a",
            role="Previously completed IPv4 archive reader present in a shared original acquisition.",
            original_acquisition_copy=str(WORK/"terminal-provenance/root-associated-IPv4-archive-reader-acquisition-r1.json"),
            acquisition_bytes=23734,
            acquisition_sha256="9fdf58f25f01282d1cb5a0ef821bbd5d0f968cb8aa83df137800477ef50651f5",
            in_aton_qualification_phase=False,added_in_aton_calls=0,
            newly_executed_by_retention=False),
        second_retention_preflight=dict(job="1a2c51cefe6-49c7-1cdce",exit_code=1,
            stdout_bytes=0,stderr_bytes=1668,frozen_plan_created=False,
            reason="Associated IPv4 reader terminal/streams were present, but its original start reply was in another acquisition.",
            resolution="Retain the exact complete original acquisition copied by root; no stage rerun."),
        historical_auxiliary_stream_gap=dict(job=HISTORICAL_AUXILIARY_STREAM_GAP,
            observed_exit=0,full_original_streams_retained=False,required_qualification_phase=False,
            no_streams_synthesized=True),
        source_revision=dict(R1=LEGACY_SOURCE_COMMIT,R2=SOURCE_COMMIT,C_implementation=C_SOURCE_COMMIT,
            native_rebinding=OBSERVATIONS["source_revision"],live_remote_rechecked_by_retainer=False),
        retained_R1_compiler_contract_files=[str(p) for p in DIAGNOSTIC_FIXTURES],
        retained_inert_UUID_files=[str(p) for p in UUID_FIXTURES],
        inert_UUID_scope="Exact two files only; no recursive qualification of the old UUID build.",
        default_runtime_adopted=False,full_linux_acceptance="HOLD",
        new_compiler_calls=0,new_target_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0,extracted_files=0)
    return documents,summary


def source_publication_rows(collection,native):
    names=sorted(name for name in native["inputs"] if "in_aton_v1" in name or "in-aton-v1" in name)
    require(len(names)==38,"Exact in_aton runtime source inventory differs")
    rows=[]
    for name in names:
        path=REPO/relative_name(name);raw=collection.add(path,native["inputs"][name])
        rows.append(dict(repository_path=name,local_path=str(path),bytes=len(raw),sha256=sha(raw),
            git_blob=git(raw),origin="Exact completed R2 qualification input; no content change."))
    path=REPO/ORIGINAL_DOC_PATH
    raw=collection.add(path)
    require(raw==collection.add(SOURCE_WORK/"repo"/ORIGINAL_DOC_PATH),
            "Historical source-only document differs")
    rows.append(dict(repository_path=ORIGINAL_DOC_PATH,local_path=str(path),bytes=len(raw),
        sha256=sha(raw),git_blob=git(raw),origin="Unchanged historical R2 source-only document."))
    for name in (DOC_PATH,RETAINER_PATH):
        path=PUBLICATION/"repo"/name;raw=collection.add(path)
        rows.append(dict(repository_path=name,local_path=str(path),bytes=len(raw),sha256=sha(raw),
            git_blob=git(raw),origin="New data-only retainer or separate qualification prose outside the 88 native inputs."))
    require(len(rows)==PUBLIC_SOURCE_FILES and len({r["repository_path"] for r in rows})==PUBLIC_SOURCE_FILES,
            "Publication source count or path collision")
    return sorted(rows,key=lambda row:row["repository_path"])


def preparation_extra_paths():
    return (DONOR,PREP/"donor-and-primary-read-acquisition-r1.json",
            PREP/"intake-acquisition-r1.json",PREP/"phase-and-contract-acquisition-r1.json",
            PREP/"intake-r1/owned-file-inventory.json",
            PREP/"intake-r1/preparation-document-index.json",
            PREP/"intake-r1/completed-observation-projection.json",
            PREP/"original-phase-discovery-r1.json",PREP/"completed-observation-lock-r1.json",
            PREP/"source-write-r1.json",PREP/"source-delta-r1.diff",
            PREP/"retainer-source-acquisition-r1.json",
            PREP/"retainer-source-r1.py",PREP/"native-qualification-doc-r1.md",
            PREP/"preflight-failure-acquisition-r1.json",
            PREP/"source-write-r2.json",PREP/"source-revision-r2.diff",
            PREP/"retainer-revision-r2-acquisition.json",
            PREP/"source-write-payload-r1.json",PREP/"document-revision-r2.diff",
            PREP/"retainer-source-r2.py",PREP/"native-qualification-doc-r2.md",
            PREP/"preflight-failure-acquisition-r2.json",PREP/"source-write-r3.json",
            PREP/"source-revision-r3.diff",PREP/"document-revision-r3.diff",
            PREP/"retainer-revision-r3-acquisition.json")

def select_process_documents(collection):
    """Preserve original receipt JSON as complete UTF-8, not JS-normalized values."""
    result = {}
    for name in sorted(collection.files):
        path = Path(name)
        if path.suffix != ".json":
            continue
        if not any(word in name.lower() for word in
                   ("acquisition", "terminal", "provenance", "original-request",
                    "original-source-process", "root-full-source-review")):
            continue
        raw = collection.objects[collection.files[name]["object"]]
        value = strict(raw)
        result[name] = value
    for name in RECEIPT_PINS:
        require(str(BASE/name) in result, "Required original receipt omitted")
    return result

# Unchanged reviewed string-util R2 primitive: compact_process_bindings
def compact_process_bindings(documents):
    starts, statuses, streams, provenance = {}, {}, {}, {}
    for name, document in documents.items():
        for row in nested_objects(document):
            job = row.get("job")
            if isinstance(job, dict) and isinstance(job.get("id"), str):
                starts.setdefault(job["id"], {})[sha(dumps(row))] = row
                provenance.setdefault(job["id"], set()).add(name)
            job = row.get("job_id")
            if not isinstance(job, str):
                continue
            if {"exit_code","output_complete","log_bytes"} <= set(row):
                statuses.setdefault(job, {})[sha(dumps(row))] = row
                provenance.setdefault(job, set()).add(name)
            if {"stdout","stderr"} <= set(row) and all(isinstance(row[k], dict)
                  and {"offset","next_offset","size","bytes_hex","text","eof"} <= set(row[k])
                  for k in ("stdout","stderr")):
                streams.setdefault(job, {})[sha(dumps(row))] = row
                provenance.setdefault(job, set()).add(name)
    observed = {}
    for job in sorted(set(starts) | set(statuses) | set(streams)):
        launches = list(starts.get(job, {}).values())
        finals = [row for row in statuses.get(job, {}).values()
                  if row.get("output_complete") is True and type(row.get("exit_code")) is int]
        record = dict(original_documents=sorted(provenance[job]),
                      observed_launch_states=sorted({str(r["job"].get("launch_state")) for r in launches}),
                      actual_launch_response_count=len(launches),
                      terminal_observed=bool(finals), original_stream_read_count=len(streams.get(job,{})))
        if not finals:
            record["state"] = "NO_COMPLETE_TERMINAL_IN_RETAINED_DOCUMENTS"
            observed[job] = record
            continue
        require(len({r["exit_code"] for r in finals}) == 1, "Conflicting terminal exits: " + job)
        status = max(finals, key=lambda r:r.get("at_unix_ms",0))
        record["actual_terminal_status"] = status
        try:
            require(status.get("timed_out") is False and status.get("output_durable") is True,
                    "Incomplete or timed-out original process")
            assembled = {}
            reads = list(streams.get(job,{}).values())
            for channel in ("stdout","stderr"):
                size = status["log_bytes"][channel]["stored"]
                require(status["log_bytes"][channel]["seen"] == size and
                        status["log_synced"][channel] is True and
                        status["log_truncated"][channel] is False and
                        status["log_errors"][channel] is None, "Incomplete original terminal log")
                final_reads = [r for r in reads if r[channel]["size"] == size]
                full = assemble_process_channel(final_reads, channel, size)
                complete_raw = bytes.fromhex(full.pop("bytes_hex"))
                for read in reads:
                    part = read[channel]
                    data = bytes.fromhex(part["bytes_hex"])
                    require(type(part["offset"]) is int and type(part["next_offset"]) is int and
                            type(part["size"]) is int and 0 <= part["offset"] <= part["next_offset"] <= part["size"] <= size and
                            len(data) == part["next_offset"]-part["offset"] and
                            data.decode("utf-8") == part["text"] and
                            complete_raw[part["offset"]:part["next_offset"]] == data,
                            "Earlier bounded stream disagrees with full terminal stream")
                full["all_original_reads_consistent"] = True
                assembled[channel] = full
            record["verified_complete_streams"] = assembled
            record["state"] = "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"
        except (ValueError, KeyError, TypeError) as error:
            record["state"] = "TERMINAL_KNOWN_STREAM_BINDING_INCOMPLETE"
            record["binding_gap"] = str(error)
        observed[job] = record
    for job, (phase, code) in REQUIRED_JOBS.items():
        require(job in observed, "Missing required original stage: " + job)
        row = observed[job]
        require(row["state"] == "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS" and
                row["actual_terminal_status"]["exit_code"] == code and
                row["actual_launch_response_count"] > 0,
                "Required original stage lacks its launch, outcome or full logs: " + job)
        row["required_phase"] = phase
        row["expected_original_exit_code"] = code
    return dict(schema=PROCESS_SCHEMA, processes=observed,
                required_process_count=len(REQUIRED_JOBS),
                complete_terminal_count=sum(v["terminal_observed"] for v in observed.values()),
                full_stream_bound_count=sum(v["state"] == "COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"
                                            for v in observed.values()),
                preserved_nonzero_exits={k:v["actual_terminal_status"]["exit_code"] for k,v in observed.items()
                                         if v["terminal_observed"] and v["actual_terminal_status"]["exit_code"] != 0},
                launch_state_not_rewritten=True, target_children_not_durable_runtime_jobs=True,
                new_compiler_calls=0, new_target_calls=0)

# Unchanged reviewed string-util R2 primitive: process_payload
def process_payload(collection, documents, observations):
    sources = {}
    for name in sorted(documents):
        row = collection.files[name]
        raw = collection.objects[row["object"]]
        sources[name] = dict(identity={k:row[k] for k in ("bytes","sha256","git_blob")},
                             raw_utf8=raw.decode("utf-8"))
    return dumps(dict(schema=PROCESS_SCHEMA, original_documents=sources,
                      process_bindings=observations,
                      byte_preservation="Each raw_utf8 string encodes the complete unmodified original document. Integers inside it retain their original lexical bytes.",
                      new_target_calls=0, new_compiler_calls=0))

# Unchanged reviewed string-util R2 primitive: retention_manifest
def retention_manifest(collection, qualification, plan_identity, additions, observations):
    return dict(schema=SCHEMA, original_work_root=str(WORK),
                original_repository_root=str(REPO),
                owned_roots=[str(p) for p in OWNED+EXTERNAL],
                files=dict(sorted(collection.files.items())),
                system_prerequisites=dict(sorted(collection.system.items())),
                qualification=qualification, retention_plan=plan_identity,
                post_plan_extra_evidence=additions,
                identity_bindings=collection.references,
                original_process_summary=observations,
                format_scope="Every logical original is recoverable from its exact objects/<sha256> payload. System prerequisites under /usr are identified separately and are not falsely described as archived executables.",
                native_observation_bytes_unchanged=True)

# Adapted reviewed restoration: also check retained extracted-file bytes.
def restore_frozen_plan(path, expected_sha256):
    raw = raw_regular(path)
    require(re.fullmatch("[0-9a-f]{64}", expected_sha256) and sha(raw)==expected_sha256,
            "Explicit reviewed plan SHA differs")
    plan = strict(raw)
    require(plan["schema"]==PLAN_SCHEMA and plan["status"]=="FROZEN_DATA_ONLY_PREFLIGHT",
            "Wrong frozen plan schema")
    require(plan["original_work_root"]==str(WORK) and
            plan["original_repository_root"]==str(REPO), "Plan roots differ")
    equal(plan["original_roots"], [str(p) for p in OWNED], "Plan owned roots differ")
    equal(plan["retained_external_roots"], [str(p) for p in EXTERNAL], "External roots differ")
    match_identity(raw_regular(canonical(str(Path(__file__).absolute()))), plan["retainer"], "retainer")
    collection = Collection()
    for name,row in plan["files"].items():
        collection.add(canonical(name), row)
        equal(collection.files[name], row, "Frozen logical-file record differs")
    for name,row in plan["system_prerequisites"].items():
        collection.add(canonical(name), row)
    equal(collection.stats(), {**plan["collection"],"declared_identity_bindings":0},
          "Restored frozen inventory differs")
    # Byte/path identity validation; never a rerun of a module verifier.
    for binding in plan["declared_identity_bindings"]:
        document = collection.document(canonical(binding["document"]))
        equal(pointer_value(document,binding["pointer"]),binding["recorded_identity"],
              "Frozen declared identity field changed")
        target = canonical(binding["target"])
        row = binding["recorded_identity"]
        data = collection.add(target)
        if "byte_offset" in row:
            start=row["byte_offset"]
            require(type(start) is int and 0<=start<=len(data) and
                    row["bytes"]<=len(data)-start, "Frozen region outside original")
            data=data[start:start+row["bytes"]]
        match_identity(data,row,binding["pointer"])
        if "retained_region_path" in binding:
            region_data=collection.add(canonical(binding["retained_region_path"]))
            match_identity(region_data,row,"retained complete original region")
            require(region_data==data,"Retained region no longer equals its parent slice")
    collection.references = plan["declared_identity_bindings"]
    require(raw_regular(path)==raw, "Plan changed during restoration")
    return plan, collection

# Unchanged reviewed string-util R2 primitive: archive_bytes
def archive_bytes(manifest, collection):
    sink=io.BytesIO()
    with tarfile.open(fileobj=sink, mode="w:xz", format=tarfile.USTAR_FORMAT, preset=6) as stream:
        rows=[("manifest.json",dumps(manifest))]+sorted(collection.objects.items())
        for name,raw in rows:
            member=tarfile.TarInfo(name)
            member.type=tarfile.REGTYPE;member.mode=0o644;member.uid=0;member.gid=0
            member.uname="";member.gname="";member.mtime=0;member.size=len(raw)
            stream.addfile(member,io.BytesIO(raw))
    return sink.getvalue()

# Unchanged reviewed string-util R2 primitive: parts_descriptor
def parts_descriptor(raw):
    whole=archive_identity(raw);parts=[]
    for index,offset in enumerate(range(0,len(raw),PART_BYTES)):
        part=raw[offset:offset+PART_BYTES]
        parts.append(dict(index=index,name="evidence.tar.xz.part-%04d"%index,
                          offset=offset,bytes=len(part),sha256=sha(part),git_blob=git(part)))
    return dict(schema=PART_SCHEMA,archive=whole,part_bytes=PART_BYTES,parts=parts,
                part_count=len(parts),
                reassembly="Concatenate parts in index order without modifying any byte.")



def preflight(output):
    global WRITE_ROOT
    configure_observations()
    output=canonical(str(Path(output).absolute()))
    allowed_path(output,(PREP,))
    require(not output.exists(),"Preflight output must be new")
    WRITE_ROOT=output
    collection=Collection()
    for root in OWNED:
        collection.collect_tree(root)
    require(sha(collection.add(DONOR))==DONOR_SHA256,"Reviewed donor bytes differ")
    for path in preparation_extra_paths():
        collection.add(path)
    documents,qualification=bind_primary(collection)
    sources=source_publication_rows(collection,documents["native"])
    process_documents=select_process_documents(collection)
    observations=compact_process_bindings(process_documents)
    auxiliary=observations["processes"].get(HISTORICAL_AUXILIARY_STREAM_GAP)
    require(type(auxiliary) is dict and auxiliary["terminal_observed"] is True and
            auxiliary["actual_terminal_status"]["exit_code"]==0 and
            auxiliary["state"]=="TERMINAL_KNOWN_STREAM_BINDING_INCOMPLETE" and
            HISTORICAL_AUXILIARY_STREAM_GAP not in REQUIRED_JOBS,
            "Historical auxiliary stream gap must remain explicit and outside required qualification")
    raw_process=process_payload(collection,process_documents,observations)
    compressed=gzip.compress(raw_process,compresslevel=9,mtime=0)
    require(gzip.decompress(compressed)==raw_process,"Process compression is not lossless")
    process_format=dict(
        schema=PROCESS_SCHEMA,public_filename="process-observations.json.gz",compression="gzip",mtime=0,
        uncompressed=dict(bytes=len(raw_process),sha256=sha(raw_process),git_blob=git(raw_process)),
        compressed=dict(bytes=len(compressed),sha256=sha(compressed),git_blob=git(compressed)),
        original_documents={name:{k:collection.files[name][k] for k in ("bytes","sha256","git_blob")}
                            for name in sorted(process_documents)},
        exact_original_UTF8_and_integer_lexemes_preserved=True)
    plan=dict(schema=PLAN_SCHEMA,status="FROZEN_DATA_ONLY_PREFLIGHT",
        retainer=identity(canonical(str(Path(__file__).absolute()))),
        original_work_root=str(WORK),original_repository_root=str(REPO),
        original_roots=[str(p) for p in OWNED],
        explicitly_excluded_output_roots=[str(p) for p in EXCLUDED],
        retained_external_roots=[str(p) for p in EXTERNAL],
        files=dict(sorted(collection.files.items())),
        system_prerequisites=dict(sorted(collection.system.items())),
        declared_identity_bindings=collection.references,
        pinned_report_documents={label:identity(BASE/value[0]) for label,value in REPORT_PINS.items()},
        source_publication=sources,qualification=qualification,
        original_process_bindings=observations,process_format=process_format,
        collection=collection.stats(),
        package_format=dict(validation_directory=VALIDATION,source_files=PUBLIC_SOURCE_FILES,fixed_artifacts=8,
            archive_part_bytes=PART_BYTES,total_publication_files="41 source files + 8 fixed artifacts + archive part count",
            archive="Deterministic USTAR inside XZ; manifest first, one member per full original SHA256.",
            process_delivery="Lossless gzip with mtime=0, with complete original UTF-8 documents.",
            added_at_package="Exact frozen plan and explicitly supplied new review/acquisition extras only."),
        new_compiler_calls=0,new_native_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0)
    save(output/"retention-plan.json",dumps(plan))
    save(output/"retainer-source.py",raw_regular(canonical(str(Path(__file__).absolute()))))
    report=dict(schema=PLAN_SCHEMA,status="PASS_DATA_ONLY_PREFLIGHT",
        plan=identity(output/"retention-plan.json"),retainer=plan["retainer"],collection=collection.stats(),
        process_documents=len(process_documents),required_original_processes=observations["required_process_count"],
        original_processes_with_full_streams=observations["full_stream_bound_count"],
        original_processes_with_terminal=observations["complete_terminal_count"],
        preserved_nonzero_exits=observations["preserved_nonzero_exits"],
        unclosed_or_incomplete_original_processes={key:value["state"] for key,value in observations["processes"].items()
            if value["state"]!="COMPLETE_TERMINAL_AND_FULL_ORIGINAL_STREAMS"},
        process_uncompressed=process_format["uncompressed"],process_gzip=process_format["compressed"],
        source_files=len(sources),native_counts=OBSERVATIONS["native_counts"],
        root_saved_replay_counts=OBSERVATIONS["replay_counts"],
        new_compiler_calls=0,new_native_calls=0,new_source_interpretations=0,
        new_saved_verifier_runs=0,new_decoder_calls=0,archive_created=False)
    save(output/"preflight-report.json",dumps(report))
    return report

def readme(summary,descriptor):
    retained=summary["retention"];qualification=summary["qualification"]
    native=qualification["native"];replay=qualification["root_public_saved_replay"]
    return f"""# Linux in_aton R2: retained ordinary observations

R2 source: {SOURCE_COMMIT}.
Unchanged original-C implementation: {C_SOURCE_COMMIT}.
Native pin revision: {qualification["source_revision"]["native_rebinding"]}.
Default adoption remains **false**; full Linux acceptance remains **HOLD**.

## Original failure and precise correction

R1 source interpretation and its 87-input synthetic preflight remain historical
source/data evidence. First R1 compilation returned 2 with empty compiler streams.
Outer job 1a2c4ad2ac5-49c7-1bfa1 returned 2, with 353 stdout bytes and 1,339 stderr
bytes. It made one subject attempt, no second subject compile, no core gate
compile and no target call. Internal code 65 is only a static contract inference.

The private byte-order helper used checked shifts without declaring trap.
R2 adds only trap to that HIA declaration; the numerical body and public calling
convention are unchanged. The author now enforces the fixed effect contract.
Four templates and seven source refusal controls were checked before R2 compilation.

R2 source interpretation recorded 1,112 calls, 9,552 virtual loads, zero stores,
four reused-object calls, two caller updates and three incorrect witnesses.
The independent saved-data audit found all R1/R2 numeric and access fields equal
apart from four reused-object identity occurrences. It did not rerun the model
or the original 13 literal checks.

The R2 snapshot has 89 files: 76 unchanged, 12 changed and one added inert
effect-contract fixture. Its runtime closure has 88 inputs. The old 87-input
synthetic run is not relabeled as an R2 run. Original C, memory, reader and Make
implementation bytes remain unchanged; all changed identity pins are explicit.

## Completed native observations

There are **{native["total_hia_calls"]} HIA calls**,
**{native["linux_wrapper_calls"]} C wrapper calls**,
**{native["linux_getter_calls"]} getter calls**, and
**{native["linux_original_algorithm_entries"]} observed original C entries**.

The schedule is 1,105 ordinary calls (1,102 catalog plus three shape records),
64 geometry, four same-allocation, 24 protected-child and three wrong-template
calls. Correct calls total 1,197. Journals contain 7,200 attempt/return events,
two separately counted caller updates and 2,394 independent guarded allocations.
All 88 runtime inputs, 397 artifacts, complete roots, guards, loaded text,
compile logs and protected child outcomes are retained.

The 24 protected children comprise 12 admitted resident read-only cases, six
resident required-byte refusals, two empty no-access probes and four shape
no-access probes. Two use null pointers. Inaccessible bytes are never reported
as observed. The actual original entry marker is volatile; its upper word is
fixed zero, not a warning counter.

Actual C compilation had nine dependencies, two dynamic exports and zero
undefined imports. Seven exact original regions and ten complete parent files
remain bound. No whole original kernel translation unit or public header is
described as compiled. Signed plain char, modulo-32-bit group arithmetic, full
group OR, dot/newline handling, fourth-separator stopping and the fixed
little-endian htonl chain are preserved.

All four actual builds retain body stack 2,936 bytes, entry-inclusive peak 2,944
and required 12,928 under the unchanged 65,536-byte policy. They made eight
subject and four core gate compiler calls. Each incorrect implementation was
compiled twice, admitted and actually called once.

The sole public saved replay read {qualification["original_replay_read_inputs"]}
identity-bound inputs, recomputed four builds/four export paths, rejected
{replay["malformed_record_rejections"]} malformed records and blocked four probes.
Four static decoder processes and four paired spawn observations are separate
from zero new targets, C/getter calls, compilers, library loads and target children.
No additional producer replay was run.

## Process and file preservation

Auxiliary data writer {HISTORICAL_AUXILIARY_STREAM_GAP} has an observed exit-0
terminal, but its complete original stream reads are absent. It is not a required
qualification phase; the gap remains explicit and no streams are synthesized.
Required source, R1 failed compilation and R2 build/native/replay phases retain
their actual launch, terminal and complete logs.

The shared root receipt also contains the previously completed IPv4 archive
reader 1a2c4e14953-49c7-1c62a. Root retained its complete original acquisition as
an exact local copy. It is auxiliary provenance, not an in_aton qualification
phase or an additional in_aton replay. No archive reader was rerun to recover it.

Exactly six in_aton workspaces are collected. Only report-named fixed core and
disjoint inputs are retained. UUID contributes exactly build-r1/report.json and
build-r1/subject.so as inert data; its workspace is not recursively collected. Two exact historical
compiler-contract files named in the R1 diagnosis are also retained: the locked
selfhost generator and names module from string-util-v1/compile-diagnostics-r1.
That directory is not recursively collected.

There are {retained["logical_files"]} logical files,
{retained["unique_objects"]} complete payloads and {retained["logical_bytes"]}
logical bytes. Absolute original paths, sizes, SHA-256 and Git blob identities
remain bound. /usr prerequisites are identified separately.

manifest.json is the first archive member; its bytes equal the external
retention-manifest.json. Other members are named objects/<SHA256>. process-observations.json.gz losslessly preserves complete
raw UTF-8 acquisition documents and exact original integer lexemes. Original
documents are also archived individually. File presence does not imply process
success. Protected children are separate from durable H process jobs.

## Verify every payload without extraction

Archive size: {descriptor["archive"]["bytes"]} bytes.
Archive SHA-256: {descriptor["archive"]["sha256"]}.
Ordered parts: {descriptor["part_count"]}, each at most 5 MiB.

    cat evidence.tar.xz.part-* > evidence.tar.xz
    sha256sum evidence.tar.xz

From the repository root:

    python3 tools/retain_linux_in_aton_v1_evidence.py \\
      --verify-archive {VALIDATION}/archive-parts.json \\
      --expected-sha256 {descriptor["archive"]["sha256"]}

The standalone reader checks every part, member and canonical identity without
extraction, project import, model, interpreter, compiler, target, decoder or saved
qualification execution. Its result records data retention only.
"""


def package(plan_path, plan_sha256, extra_evidence):
    global WRITE_ROOT
    configure_observations()
    WRITE_ROOT=PUBLICATION
    require(not (PUBLICATION/"publication-inventory-r1.json").exists(),
            "A completed publication stage must remain immutable")
    plan_path=canonical(str(Path(plan_path).absolute()))
    allowed_path(plan_path,(PREP,))
    plan,collection=restore_frozen_plan(plan_path,plan_sha256)
    plan_identity=identity(plan_path);collection.add(plan_path,plan_identity)
    additions=[]
    for name in extra_evidence:
        path=canonical(str(Path(name).absolute()))
        allowed_path(path,OWNED)
        require(path!=plan_path and str(path) not in plan["files"],
                "Extra evidence must be an explicitly new review/acquisition file")
        collection.add(path);additions.append(identity(path))
    documents={name:strict(collection.objects[collection.files[name]["object"]])
               for name in plan["process_format"]["original_documents"]}
    observations=plan["original_process_bindings"]
    raw_process=process_payload(collection,documents,observations)
    compressed=gzip.compress(raw_process,compresslevel=9,mtime=0)
    match_identity(raw_process,plan["process_format"]["uncompressed"],"raw process document")
    match_identity(compressed,plan["process_format"]["compressed"],"process gzip")
    require(gzip.decompress(compressed)==raw_process,"Process gzip restoration differs")
    manifest=retention_manifest(collection,plan["qualification"],plan_identity,additions,observations)
    manifest_raw=dumps(manifest)
    raw_archive=archive_bytes(manifest,collection)
    descriptor=parts_descriptor(raw_archive)
    validation=PUBLICATION/"repo"/VALIDATION
    require(not validation.exists(),"Validation output must be new")
    save(validation/"retention-manifest.json",manifest_raw)
    save(validation/"process-observations.json.gz",compressed)
    save(validation/"process-observations-format.json",dumps(plan["process_format"]))
    for row in descriptor["parts"]:
        save(validation/row["name"],raw_archive[row["offset"]:row["offset"]+row["bytes"]])
    save(validation/"archive-parts.json",dumps(descriptor))
    result=verify_archive(validation/"archive-parts.json",descriptor["archive"]["sha256"])
    require(result["logical_files"]==len(collection.files) and
            result["unique_objects"]==len(collection.objects) and
            result["all_members_read"] is True,"Full-member archive check differs")
    save(validation/"archive-reader-result.json",dumps(result))
    summary=dict(schema=SCHEMA,status="PASS_RETAINED_BYTES_AND_COMPLETE_ARCHIVE",
                 qualification=plan["qualification"],retention=collection.stats(),
                 process_documents=len(documents),process_format=plan["process_format"],
                 frozen_plan=plan_identity,extra_evidence=additions,
                 archive=descriptor["archive"],archive_parts=descriptor["parts"],
                 producer_archive_reader=identity(validation/"archive-reader-result.json"),
                 source_files=plan["source_publication"],
                 new_target_calls=0,new_compiler_calls=0,new_source_interpretations=0,
                 new_saved_verifier_runs=0,new_decoder_calls=0,extracted_files=0)
    save(validation/"summary.json",dumps(summary))
    save(validation/"README.md",readme(summary,descriptor).encode())
    for row in plan["source_publication"]:
        src=canonical(row["local_path"]);raw=raw_regular(src);match_identity(raw,row,str(src))
        dst=PUBLICATION/"repo"/relative_name(row["repository_path"])
        if dst.exists():
            require(raw_regular(dst)==raw,"Existing publication source differs")
        else:
            save(dst,raw)
    validation_paths=sorted(p for p in validation.iterdir() if p.is_file())
    checksums="".join(sha(raw_regular(p))+"  "+p.name+"\n" for p in validation_paths).encode()
    save(validation/"checksums.sha256",checksums)
    rows=[]
    for path in sorted((PUBLICATION/"repo").rglob("*")):
        require(not path.is_symlink(),"Unexpected publication symlink")
        if not path.is_file():continue
        row=identity(path);row["local_path"]=row.pop("path")
        row["repository_path"]=str(path.relative_to(PUBLICATION/"repo"))
        rows.append(row)
    require(len(rows)==PUBLIC_SOURCE_FILES+8+len(descriptor["parts"]),"Unexpected publication inventory")
    inventory=dict(schema="heptakernel.linux-in-aton-publication-inventory.v1",
                   status="FROZEN_DATA_ONLY_PACKAGE",files=rows,file_count=len(rows),
                   total_bytes=sum(r["bytes"] for r in rows),
                   source_files=PUBLIC_SOURCE_FILES,fixed_artifacts=8,archive_parts=len(descriptor["parts"]),
                   archive=descriptor["archive"],source_revision=SOURCE_COMMIT,
                   git_objects_created_by_retainer=0,git_refs_updated=0)
    save(PUBLICATION/"publication-inventory-r1.json",dumps(inventory))
    return dict(status=inventory["status"],inventory=identity(PUBLICATION/"publication-inventory-r1.json"),
                file_count=len(rows),total_bytes=inventory["total_bytes"],
                collection=collection.stats(),archive=descriptor["archive"],
                archive_parts=len(descriptor["parts"]),all_members_read=True,
                new_target_calls=0,new_compiler_calls=0,new_saved_verifier_runs=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    actions=parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--preflight")
    actions.add_argument("--package")
    actions.add_argument("--verify-archive")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--expected-sha256")
    parser.add_argument("--extra-evidence",action="append",default=[])
    args=parser.parse_args()
    sys.addaudithook(execution_guard)
    if args.preflight:
        require(not args.extra_evidence and args.plan_sha256 is None and args.expected_sha256 is None,
                "Unexpected preflight option")
        result=preflight(args.preflight)
    elif args.package:
        require(args.plan_sha256 is not None and args.expected_sha256 is None,
                "Packaging requires the exact reviewed plan SHA")
        result=package(args.package,args.plan_sha256,args.extra_evidence)
    else:
        require(args.plan_sha256 is None and not args.extra_evidence,"Unexpected reader option")
        result=verify_archive(args.verify_archive,args.expected_sha256)
    print(json.dumps(result,sort_keys=True,allow_nan=False))


if __name__=="__main__":
    main()
