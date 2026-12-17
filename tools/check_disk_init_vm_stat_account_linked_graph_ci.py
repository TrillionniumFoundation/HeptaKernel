#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""SOURCE_ONLY: restore original bytes and link the 99-object VM-account graph once.

Two fixed Python phases run in order: the reviewed data-only restorer, then the
reviewed graph adapter. Each uses the unchanged isolated 600-second supervisor.
Only the graph adapter calls the original linker, once with its original
60-second limit. No compiler, HIA model, object, Inspector, Analyzer, provider,
native library or guest is executed. The original failed adapter attempt remains
history; the two bound successful compiler packets are complete immutable input.

All source/environment gates and original archive/log/byte caps remain fixed.
Seven <=96-member archives preserve all 173 restored and 159 graph files plus
the exact environment. Complete artifacts are mandatory. A prepared local link
receipt is separate from remote custody, independent image review and 13-root
stack acceptance; none of those future qualifications is invented here.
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
OWN_PATH = "tools/check_disk_init_vm_stat_account_linked_graph_ci.py"
WORKFLOW = ".github/workflows/disk-init-vm-stat-account-linked-graph.yml"
GRAPH_SOURCE = "tools/check_disk_init_vm_stat_account_linked_analysis_bound.py.in"
RESTORER_SOURCE = "tools/restore_disk_init_vm_stat_account_linked_inputs_bound.py.in"
BINDING_DESCRIPTOR = "validation/disk-init-vm-stat-account-linked-bound-8180/actual-binding.json"
BINDING_REVIEW = "validation/disk-init-vm-stat-account-linked-bound-8180/independent-review.json"
GRAPH_SOURCE_REVIEW = "validation/disk-init-vm-stat-account-linked-graph-source-8180/independent-source-review.json"
PARENT_REVIEW = "validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json"
PREFLIGHT_REPORT = "validation/exact-original-linker-preflight-49981683749/original-run/preflight/report.json"
PREFLIGHT_ROOT_REVIEW = "validation/exact-original-linker-preflight-49981683749/root-custody-review.json"
TRANSPORT_MODE = "artifact-only-v1"
PHASE_TIMEOUT_SECONDS = {"restore": 600, "graph": 600}
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_ARCHIVE_BYTES = 128 * 1024 * 1024
MAX_ARCHIVE_FILES = 96
MAX_LOG_BASE64_CHARS = 24 * 1024 * 1024
ENVIRONMENT_MAX_FILE_BYTES = 32 * 1024 * 1024
ENVIRONMENT_MAX_TOTAL_BYTES = 96 * 1024 * 1024
CI_SCHEMA = "heptakernel.vm-stat-account-linked99-artifact-only-ci.v1"
FILE_MARKER = "HEPTAKERNEL_VM_STAT_ACCOUNT_GRAPH_FILE_V1"
PART_MARKER = "HEPTAKERNEL_VM_STAT_ACCOUNT_GRAPH_PART_V1"
LINKER = "/usr/bin/x86_64-linux-gnu-ld.bfd"
CONTAINER = "debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0"
ENVIRONMENT_DIRECTORY_NAME = "heptakernel-vm-stat-account-graph-environment"
OUTPUT_DIRECTORY_NAME = "heptakernel-vm-stat-account-linked99-graph"
SETUP_NAMES = (
    "update.argv.txt", "update.stdout", "update.stderr", "install.argv.txt",
    "install.stdout", "install.stderr", "step.exit",
)
FUTURE_SEPARATE_STAGE_RESULTS = {
    "restoration_report": None, "graph_report": None, "graph_image": None,
    "independent_image_review": None, "inspection_report": None,
    "thirteen_root_stack_report": None,
}
FIXED_INPUTS = json.loads(r'''{
  "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in": {
    "bytes": 36143,
    "sha256": "1d90cdefbee3ae45cf4aaaaf153c3175da691fdd972c29c49da2ba5cbd952e8a",
    "git_blob": "65cfba0e87f35a9198b6e823ee21bfa3f291d99e"
  },
  "tools/check_disk_init_shared_frame_graph.py": {
    "bytes": 19611,
    "sha256": "20154e4d7fae1145cba643c66841f4fd75204919fcec68c9d61288046893cb8f",
    "git_blob": "fdaff1b60ff138feb264bcb0cbd68e3f3998836c"
  },
  "tests/hia_link_scalar_support.py": {
    "bytes": 10416,
    "sha256": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
    "git_blob": "def4050e08d9a2b64489d4c39e3739a8f0f7853e"
  },
  "tools/compile_vm_account_original.py": {
    "bytes": 10717,
    "sha256": "c8bf556173210a670b96ae4248929eb1b55be8ee98df1eeb1df882fe2618ddef",
    "git_blob": "8d87f28fbfbb47070ceb108ad30d2d27c5e61e05"
  },
  "tools/check_disk_init_shared_frame_objects.py": {
    "bytes": 24027,
    "sha256": "fcb3fee19e3b70fe4e8b2b82d9d7530012a6eb124a4cc4ec1192d553cacc5aa5",
    "git_blob": "9db079c9cea596c818119c425f3d9ce5ee15a585"
  },
  "tools/vm_views_contract.py": {
    "bytes": 7283,
    "sha256": "08ad1afdeaf23813e9292679ec0234d59baf8283dc592fcfd126ed93a3d1c509",
    "git_blob": "30323355710870075cb8793e573262cd9f5afaf1"
  },
  "src/disk_init_brk_mlock_account_vm_frame.hepta.in": {
    "bytes": 325640,
    "sha256": "50f2cc9468d25762f7d2a23a17a8a05536ecf496bb00318f82adb5e3b8ce01e9",
    "git_blob": "b10942238a89053b0f0e9d1beb08f600d7f0525f"
  },
  "src/disk_init_vm_account_transaction.hepta.in": {
    "bytes": 30449,
    "sha256": "fb3266914da0726a6e15d088b4db87bb0a3fc898f16b29f4ab3be3d3e02aa402",
    "git_blob": "e6850b0382555fde44ed9669895bf5b385f4fdbf"
  },
  "compatibility/disk-init-vm-stat-account-linked-abi.json": {
    "bytes": 8848,
    "sha256": "37f6774ac2b239fda905b958c7fe04e9965c84f3f1894316b4395495e5beff7e",
    "git_blob": "8da618c70ba4188165e294c01ec38bb0fdc914b5"
  },
  "compatibility/disk-init-vm-stat-account-transaction-contract.json": {
    "bytes": 12739,
    "sha256": "f260eefae6911c4ee1b9d372bb68c1ed625bbdc946b311b486688f02baca5c3c",
    "git_blob": "a5ba417b5fa6262b8fa71fe841dc5f3510fb6746"
  },
  "validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex": {
    "bytes": 12865,
    "sha256": "155b89903da6fc9191f1138afc2ec180e4c01a46e5bf7b242a34e492c287822c",
    "git_blob": "3969de7fbacd0437114896ea4dd7dba9a02f15fe"
  },
  "validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex": {
    "bytes": 1985,
    "sha256": "3c682f6439283755a9910d2964945d7951ea71cbb16b9fc25b488d23f2a50005",
    "git_blob": "9c5cce33f15122c6ccdc3eba14b9d5b700ff81fc"
  },
  "validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler": {
    "bytes": 885855,
    "sha256": "e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b",
    "git_blob": "74995db792aa44c4d28b3780cd851481afd206f2"
  },
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-a/evidence.tar.gz.b64": {
    "bytes": 449061,
    "sha256": "5f7403a772250af57b8191368025e15411e2e177d3dd7bd9776b5210286d41d7",
    "git_blob": "301881b18aabba25d76e7d40e1bc6309a746398e"
  },
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-b/evidence.tar.gz.b64": {
    "bytes": 212809,
    "sha256": "1fd16123a75e8f82b0aa9d78b17d45901198f0f5487e930ea4266fdbd08b724b",
    "git_blob": "5cd5991820a77ed1a0c0ecdbfc4bf5a31f9b8129"
  },
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-other/evidence.tar.gz.b64": {
    "bytes": 1364073,
    "sha256": "d34b4ea5ce18413c11b49861f41d541291d8139180b2d0a18b60ecf0e295c516",
    "git_blob": "1ede73aae06c3e36fa0ed00799d23f357a89a33f"
  },
  "validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json": {
    "bytes": 269489,
    "sha256": "43cfad2f453c0fd59ee4bdc9721912497de8c7c97c5410b73112a048d612db78",
    "git_blob": "b5dcc9da3a54a48729c11dedd2f9b0c16a2c70ef"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/evidence.tar.gz": {
    "bytes": 549473,
    "sha256": "bb4939063c529084fedc7c40731b93640400f8a0ed555625232d1c415698e1da",
    "git_blob": "50b59f6a4890b8b0b82ec16020677d117f213093"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/independent-object-review.json": {
    "bytes": 20335,
    "sha256": "43d3de1fac81c526b2f3ffce117a6de8ca18db9945111b1180be0a24b6b1a897",
    "git_blob": "83e0d85b2b82106d9d5344f5d7e70005d50cad65"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/evidence.tar.gz": {
    "bytes": 398539,
    "sha256": "7c1db0445526396921e8f27a21a523aa5691f31bfa181c795cbce413a3359575",
    "git_blob": "18ccfa42d32f8b22aecf7ea6bcbaf60b1c2123b2"
  },
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json": {
    "bytes": 9792,
    "sha256": "7490a55f74b00a200f223ef3119b3d8526960b1aeac60e89138305d53e5c938f",
    "git_blob": "083034480aed685bbe53d68226c13b50d7dccf7d"
  },
  "tools/check_disk_init_vm_stat_account_linked_analysis_bound.py.in": {
    "bytes": 52063,
    "sha256": "3f0e2197eb2d45e9b145c241414d43e4c68c10080a031346e176e39c8487d4e8",
    "git_blob": "55ffeb0fc22c93f8db3c9a276e0494d5f7379ded"
  },
  "tools/restore_disk_init_vm_stat_account_linked_inputs_bound.py.in": {
    "bytes": 74097,
    "sha256": "0cf4f6d161d6a3b322146663a70dfcb06e318d7cc86c7be0c998c62d6484c69c",
    "git_blob": "f8b76985911c69f68c8b7b27ec3cc442203e769b"
  },
  "validation/disk-init-vm-stat-account-linked-bound-8180/actual-binding.json": {
    "bytes": 21077,
    "sha256": "977193b3dd8f8ecca95043f494070e2b99913dedafede47bada9817179443998",
    "git_blob": "6a8616ef567f2c5d394fdbb7e8dbcd8be6e3013a"
  },
  "validation/disk-init-vm-stat-account-linked-bound-8180/independent-review.json": {
    "bytes": 4958,
    "sha256": "0110a4a69ee5f551a8fb8476fa5d94b82cf37a4cfcfd891a8820fdc09b305071",
    "git_blob": "c05eb453991e988ea849b4e82abc92ced4aec0e7"
  },
  "validation/disk-init-vm-stat-account-linked-graph-source-8180/independent-source-review.json": {
    "bytes": 6178,
    "sha256": "ce863215fb396caa6637fb9aa26c33e34511a02f3747e96a3ab2e2ffaf807d44",
    "git_blob": "bab2e6ad4c206c8536e9bcbd608dca6715072041"
  },
  "validation/exact-original-linker-preflight-49981683749/original-run/preflight/report.json": {
    "bytes": 140612,
    "sha256": "058e31bbb6cef141374d430adfacf39af4f0245f5fbcbce5fe1e411456f81e40",
    "git_blob": "b4f432a518acb620c391165448a0695901938be7"
  },
  "validation/exact-original-linker-preflight-49981683749/root-custody-review.json": {
    "bytes": 7009,
    "sha256": "76abe3eece0785981f4796dab6fec438fab77556d4b3928307b02738201360be",
    "git_blob": "5db4ef08c7e73aaf2ec37b9988187e91d9d664a8"
  }
}''')
SOURCE_ROLES = json.loads(r'''{
  "baseline_graph": "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in",
  "graph_reader": "tools/check_disk_init_shared_frame_graph.py",
  "scalar_reader": "tests/hia_link_scalar_support.py",
  "compiler_collector": "tools/compile_vm_account_original.py",
  "compiler_functions": "tools/check_disk_init_shared_frame_objects.py",
  "compiler_observer": "tools/vm_views_contract.py",
  "vm_source": "src/disk_init_brk_mlock_account_vm_frame.hepta.in",
  "account_source": "src/disk_init_vm_account_transaction.hepta.in",
  "source_abi": "compatibility/disk-init-vm-stat-account-linked-abi.json",
  "source_contract": "compatibility/disk-init-vm-stat-account-transaction-contract.json",
  "vm_metadata": "validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex",
  "account_metadata": "validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex",
  "compiler": "validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler",
  "parent_transport_a": "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-a/evidence.tar.gz.b64",
  "parent_transport_b": "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-b/evidence.tar.gz.b64",
  "parent_transport_other": "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-other/evidence.tar.gz.b64",
  "parent_review": "validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json",
  "vm_archive": "validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/evidence.tar.gz",
  "vm_review": "validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/independent-object-review.json",
  "account_transaction_archive": "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/evidence.tar.gz",
  "account_transaction_review": "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json",
  "bound_graph": "tools/check_disk_init_vm_stat_account_linked_analysis_bound.py.in",
  "bound_restorer": "tools/restore_disk_init_vm_stat_account_linked_inputs_bound.py.in",
  "binding_descriptor": "validation/disk-init-vm-stat-account-linked-bound-8180/actual-binding.json",
  "binding_review": "validation/disk-init-vm-stat-account-linked-bound-8180/independent-review.json",
  "graph_source_peer": "validation/disk-init-vm-stat-account-linked-graph-source-8180/independent-source-review.json",
  "preflight_report": "validation/exact-original-linker-preflight-49981683749/original-run/preflight/report.json",
  "preflight_root_review": "validation/exact-original-linker-preflight-49981683749/root-custody-review.json"
}''')
RESTORER_INPUT_PATHS = json.loads(r'''[
  "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in",
  "tools/check_disk_init_shared_frame_graph.py",
  "tests/hia_link_scalar_support.py",
  "tools/compile_vm_account_original.py",
  "tools/check_disk_init_shared_frame_objects.py",
  "tools/vm_views_contract.py",
  "src/disk_init_brk_mlock_account_vm_frame.hepta.in",
  "src/disk_init_vm_account_transaction.hepta.in",
  "compatibility/disk-init-vm-stat-account-linked-abi.json",
  "compatibility/disk-init-vm-stat-account-transaction-contract.json",
  "validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex",
  "validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex",
  "validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler",
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-a/evidence.tar.gz.b64",
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-objects-b/evidence.tar.gz.b64",
  "validation/combined-outline-original98-link-ci-50078267297/recovery-actual/original-transports/graph-other/evidence.tar.gz.b64",
  "validation/combined-outline-original98-link-ci-50078267297/independent-image-review.json",
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/evidence.tar.gz",
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/final_vm/independent-object-review.json",
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/evidence.tar.gz",
  "validation/vm-stat-account-runtime-integration-8180/original-compilation/repaired_adapter/independent-object-review.json",
  "tools/check_disk_init_vm_stat_account_linked_analysis_bound.py.in",
  "tools/restore_disk_init_vm_stat_account_linked_inputs_bound.py.in"
]''')
GRAPH_FROZEN_PATHS = json.loads(r'''[
  "tools/check_disk_init_combined_outline_vm_account_analysis_bound.py.in",
  "tools/check_disk_init_shared_frame_graph.py",
  "tests/hia_link_scalar_support.py",
  "tools/compile_vm_account_original.py",
  "tools/check_disk_init_shared_frame_objects.py",
  "tools/vm_views_contract.py",
  "src/disk_init_brk_mlock_account_vm_frame.hepta.in",
  "src/disk_init_vm_account_transaction.hepta.in",
  "compatibility/disk-init-vm-stat-account-linked-abi.json",
  "compatibility/disk-init-vm-stat-account-transaction-contract.json",
  "validation/disk-init-vm-stat-account-source-8180/expected-vm-metadata.hex",
  "validation/disk-init-vm-stat-account-source-8180/expected-adapter-metadata.hex",
  "validation/vm-stat-account-runtime-integration-8180/inputs/original-e8f-compiler"
]''')
GRAPH_OBJECT_LABELS = json.loads(r'''[
  "original-00",
  "original-01",
  "original-02",
  "original-03",
  "original-04",
  "original-05",
  "original-06",
  "original-07",
  "original-08",
  "original-09",
  "original-10",
  "original-11",
  "original-12",
  "original-13",
  "original-14",
  "original-15",
  "original-16",
  "original-17",
  "original-18",
  "original-19",
  "original-20",
  "original-21",
  "original-22",
  "original-23",
  "original-24",
  "original-25",
  "original-26",
  "original-27",
  "original-28",
  "original-29",
  "original-30",
  "original-31",
  "original-32",
  "original-33",
  "original-34",
  "original-35",
  "original-36",
  "original-37",
  "original-38",
  "original-39",
  "original-40",
  "original-41",
  "original-42",
  "original-43",
  "original-44",
  "original-45",
  "original-46",
  "original-47",
  "original-48",
  "original-49",
  "original-50",
  "original-51",
  "original-52",
  "original-53",
  "original-54",
  "original-55",
  "original-56",
  "original-57",
  "anon-map-outlined",
  "original-59",
  "original-62",
  "original-64",
  "original-65",
  "original-66",
  "original-67",
  "original-68",
  "original-70",
  "original-71",
  "original-72",
  "original-73",
  "original-74",
  "original-77",
  "original-78",
  "original-79",
  "original-80",
  "original-81",
  "original-82",
  "original-83",
  "original-84",
  "original-85",
  "original-86",
  "original-87",
  "original-88",
  "original-89",
  "shared-user-frame",
  "shared-provider-86",
  "shared-provider-87",
  "shared-provider-88",
  "shared-provider-89",
  "shared-heap",
  "shared-plan",
  "shared-transfer",
  "brk-data-admission",
  "brk-mlock-account-vm-frame",
  "brk-mlock-admission",
  "linux-may-expand-vm",
  "linux-vm-stat-account-shadow-disabled",
  "linux-vm-stat-account-shadow-enabled",
  "vm-account-transaction"
]''')
PACKAGE_VERSIONS = json.loads(r'''{
  "binutils": "2.44-3",
  "binutils-common": "2.44-3",
  "binutils-x86-64-linux-gnu": "2.44-3",
  "ca-certificates": "20250419+deb13u1",
  "git": "1:2.47.3-0+deb13u1",
  "libbinutils": "2.44-3",
  "libc6": "2.41-12+deb13u6",
  "libctf-nobfd0": "2.44-3",
  "libctf0": "2.44-3",
  "libjansson4": "2.14-2+b3",
  "libsframe1": "2.44-3",
  "python3": "3.13.5-1"
}''')
ORIGINAL_FIVE_TAR_BYTES = 13854720
FIXED_INPUT_COUNT = 28
SOURCE_INPUT_COUNT = 30
RAW_PRE_PARENT_COUNT = 394
RAW_WITH_PARENT_COUNT = 395
PACKING_COPY_COUNT = 356
OUTER_MEMBER_COUNT = 53
PHYSICAL_TASK_FILE_COUNT = 807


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


def package_inventory(raw):
    packages = {}
    for paragraph in raw.decode("utf-8").split("\n\n"):
        fields = {}
        for line in paragraph.splitlines():
            if line and not line[0].isspace():
                key, sep, value = line.partition(":")
                if sep:
                    fields[key] = value.strip()
        if fields.get("Status") != "install ok installed":
            continue
        name = fields.get("Package")
        if name:
            need(name not in packages, "unique installed package")
            packages[name] = {"version": fields.get("Version"), "architecture": fields.get("Architecture")}
    for name, expected in PACKAGE_VERSIONS.items():
        need(name in packages and packages[name]["version"] == expected,
             "explicit installed package version: " + name)
    return packages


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
    manifest = {"schema": "heptakernel.vm-stat-account-linked99-ci-archive.v1",
                "archive": identity(packed), "members": before,
                "all_regular_members_whole_byte_readback": True}
    manifest_raw = serialized(manifest)
    save(output / "archive-manifest.json", manifest_raw)
    return packed, manifest, manifest_raw


def source_inputs():
    need(Path(__file__).resolve(strict=True) == (ROOT / OWN_PATH).resolve(strict=True),
         "fixed active collector path, not the staged .in")
    need(len(FIXED_INPUTS) == FIXED_INPUT_COUNT == 28, "complete frozen checkout sources")
    saved = {}
    for relative, wanted in sorted(FIXED_INPUTS.items()):
        checked_name(relative)
        raw = read(safe_path(ROOT, relative))
        need(identity(raw) == exact_id(wanted), "complete fixed source/evidence: " + relative)
        saved[relative] = raw
    for relative, variable in ((OWN_PATH, "EXPECTED_ENTRY_GIT_BLOB"),
                               (WORKFLOW, "EXPECTED_WORKFLOW_GIT_BLOB")):
        need(relative not in saved, "separate active collector/workflow role")
        raw = read(safe_path(ROOT, relative))
        expected = os.environ.get(variable, "")
        need(re.fullmatch(r"[0-9a-f]{40}", expected)
             and identity(raw)["git_blob"] == expected,
             "complete current HEAD source bytes: " + relative)
        saved[relative] = raw
    need(len(saved) == SOURCE_INPUT_COUNT == 30, "28 fixed and two exact HEAD files")
    descriptor = exact_json(saved[BINDING_DESCRIPTOR])
    review = exact_json(saved[BINDING_REVIEW])
    source_peer = exact_json(saved[GRAPH_SOURCE_REVIEW])
    need(review["schema"] == "heptakernel.vm-stat-account-linked-bound-independent-review.v1"
         and review["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and review["blocking_findings"] == []
         and exact_id(review["source"]) == exact_id(review["candidate"]) == identity(saved[GRAPH_SOURCE])
         and exact_id(review["restorer"]) == identity(saved[RESTORER_SOURCE])
         and exact_id(review["descriptor"]) == identity(saved[BINDING_DESCRIPTOR]),
         "actual independent literal-binding review for both exact programs")
    need(descriptor["schema"] == "heptakernel.vm-stat-account-linked-graph-actual-binding.v1"
         and descriptor["status"] == "ORIGINAL_INPUT_RESULTS_BOUND_NEW_GRAPH_NOT_RUN"
         and exact_id(descriptor["source"]) == identity(saved[GRAPH_SOURCE])
         and exact_id(descriptor["restorer"]) == identity(saved[RESTORER_SOURCE])
         and descriptor["source_functions_changed"] == 0
         and descriptor["old_None_templates_preserved"] is True
         and descriptor["original_raw_JSON_reserialized"] is False,
         "actual original input binding, with unchanged program bodies")
    need(source_peer["schema"] == "heptakernel.vm-stat-account-linked-graph-independent-source-review.v1"
         and source_peer["status"] == "STATIC_SOURCE_REVIEW_PASS"
         and source_peer["blocking_findings"] == []
         and source_peer["source"] == descriptor["original_graph_template"],
         "independent full source review of the exact unbound graph")
    need(descriptor["planned_restore_input_count"] == len(RESTORER_INPUT_PATHS) == 23
         and set(RESTORER_INPUT_PATHS).issubset(saved)
         and descriptor["planned_restored_regular_files"] == 173
         and descriptor["planned_graph_outputs"] == 159
         and descriptor["planned_linked_objects"] == 99
         and descriptor["planned_exports"] == 111
         and descriptor["planned_imports"] == 96
         and descriptor["planned_external_CALLs"] == 136
         and descriptor["restoration_binding"]["graph_source"] == identity(saved[GRAPH_SOURCE]),
         "complete unchanged restoration and graph interfaces")
    for field in ("new_restoration_receipt", "new_graph_report", "new_linked_image",
                  "new_independent_image_review", "new_13_root_stack_report"):
        need(descriptor[field] is None, "no invented future qualification: " + field)
    need(set(descriptor["original_packets"]) == {"vm", "account_transaction"},
         "two exact original successful compile packets")
    for role, packet in descriptor["original_packets"].items():
        binding = descriptor["graph_binding"][role]
        restored_binding = descriptor["restoration_binding"][role]
        need({key: value for key, value in restored_binding.items() if key != "archive"} == binding
             and restored_binding["archive"] == exact_id(packet["archive"])
             and packet["archive"]["path"] == SOURCE_ROLES[role + "_archive"]
             and packet["independent_object_review"]["path"] == SOURCE_ROLES[role + "_review"]
             and identity(saved[SOURCE_ROLES[role + "_archive"]]) == restored_binding["archive"]
             and identity(saved[SOURCE_ROLES[role + "_review"]]) == binding["review"]
             and exact_id(packet["report"]) == binding["report"]
             and exact_id(packet["object"]) == binding["object"]
             and exact_id(packet["configuration"]) == binding["configuration"]
             and exact_id(packet["workflow"]) == binding["workflow"]
             and packet["source_commit"] == binding["source_commit"]
             and packet["run_id"] == binding["run_id"]
             and packet["run_attempt"] == binding["run_attempt"]
             and packet["original_archive_members"] == 18
             and packet["original_compiler_invocations"] == 2
             and packet["new_compiler_invocations"] == 0,
             "same full immutable archive, raw review and official provenance: " + role)
    preflight = exact_json(saved[PREFLIGHT_REPORT])
    preflight_root = exact_json(saved[PREFLIGHT_ROOT_REVIEW])
    need(preflight["status"] == "STATIC_DEPENDENCY_PREFLIGHT_PASS_LINK_NOT_RUN"
         and preflight["declared_container"] == CONTAINER
         and preflight["required_explicit_package_versions"] == PACKAGE_VERSIONS
         and preflight["actual_loader_selection_or_linker_launch_qualified"] is False
         and preflight_root["original_report"] == identity(saved[PREFLIGHT_REPORT])
         and preflight_root["status"] ==
             "ACTUAL_STATIC_DEPENDENCY_PREFLIGHT_PASS_ORIGINAL_SELECTED_RECEIPTS_RETAINED",
         "historical exact-tool preflight, not an actual new link")
    plan = restoration_plan(saved, descriptor)
    return saved, descriptor, plan, {
        "bound_graph": identity(saved[GRAPH_SOURCE]),
        "bound_restorer": identity(saved[RESTORER_SOURCE]),
        "actual_binding": identity(saved[BINDING_DESCRIPTOR]),
        "independent_bound_review": identity(saved[BINDING_REVIEW]),
        "independent_graph_source_review": identity(saved[GRAPH_SOURCE_REVIEW]),
        "original_compile_packets": descriptor["original_packets"],
        "all_checkout_source_bytes_checked_before_output_or_child": True,
        "new_graph_or_image_qualified_here": False}


def restoration_plan(saved, descriptor):
    files = {}
    def add(name, wanted, mode=0o600):
        checked_name(name)
        need(name not in files and mode in (0o500, 0o600), "unique fixed original output role")
        files[name] = {**exact_id(wanted), "mode": mode}
    need(len(GRAPH_FROZEN_PATHS) == len(set(GRAPH_FROZEN_PATHS)) == 13,
         "thirteen original graph source/tool copies")
    for path in GRAPH_FROZEN_PATHS:
        add("sources/" + path, identity(saved[path]))
    parent_review = exact_json(saved[PARENT_REVIEW])
    need(parent_review["schema"] ==
             "heptakernel.combined-outline-vm-account-original-image-independent-review.v1"
         and parent_review["status"] == "PASS" and parent_review["blocking_findings"] == []
         and parent_review["original_report"] == descriptor["original_parent_graph_report"]
         and parent_review["runtime_activation"] is False
         and parent_review["full_integrated_stack_proved"] is False,
         "actual complete parent98 saved-byte review")
    rows = parent_review["original_graph_member_identities"]
    need(len(rows) == 113 and len({row["path"] for row in rows}) == 113,
         "complete independent parent113 member identities")
    for row in rows:
        need(row["mode"] == 0o600, "original parent mode0600")
        add("parent-graph/" + checked_name(row["path"]), row, row["mode"])
    add("reviews/parent-98.json", identity(saved[PARENT_REVIEW]))
    for label in ("a", "b", "other"):
        path = SOURCE_ROLES["parent_transport_" + label]
        add("original-transports/parent-" + label + ".tar.gz.b64", identity(saved[path]))
    for role, packet in descriptor["original_packets"].items():
        rows = packet["original_files_before_report"]
        need(len(rows) == 17 and "report.json" not in rows, "seventeen original pre-report files")
        for name, row in rows.items():
            checked_name(name)
            need(set(row) == {"bytes", "sha256", "git_blob", "mode"}
                 and row["mode"] == (0o500 if name == "compiler" else 0o600),
                 "exact compiler-data mode preserved")
            add("compiled/" + role + "/" + name, row, row["mode"])
        add("compiled/" + role + "/report.json", packet["report"])
        add("reviews/" + role + ".json", identity(saved[SOURCE_ROLES[role + "_review"]]))
        add("original-transports/" + role + ".tar.gz",
            identity(saved[SOURCE_ROLES[role + "_archive"]]))
    add("graph-adapter.py", identity(saved[GRAPH_SOURCE]))
    add("original-restorer.py", identity(saved[RESTORER_SOURCE]))
    need(len(files) == 172 and sum(row["mode"] == 0o500 for row in files.values()) == 2,
         "complete172 fixed original copies, only two original compiler data modes0500")
    return files


def verify_restoration(run, saved, descriptor, planned):
    directory = run / "restored"
    raw = read(directory / "report.json")
    report = exact_json(raw)
    expected_inputs = {str(run / "inputs" / path): identity(saved[path])
                       for path in RESTORER_INPUT_PATHS}
    expected_arguments = {
        "--source-root": str(directory / "sources"),
        "--parent-graph-directory": str(directory / "parent-graph"),
        "--parent-review": str(directory / "reviews/parent-98.json"),
        "--vm-compile-directory": str(directory / "compiled/vm"),
        "--vm-review": str(directory / "reviews/vm.json"),
        "--account-transaction-compile-directory": str(directory / "compiled/account_transaction"),
        "--account-transaction-review": str(directory / "reviews/account_transaction.json"),
    }
    need(report["schema"] == "heptakernel.vm-stat-account-linked-graph-data-restoration.v1"
         and report["status"] == "ORIGINAL_GRAPH_INPUT_BYTES_RESTORED"
         and report["original_inputs"] == expected_inputs
         and report["original_input_count"] == 23
         and report["restored_files_before_report"] == planned
         and report["restored_files_before_report_count"] == len(planned) == 172
         and report["restored_files_including_report_count"] == 173
         and report["original_parent_graph_members"] == 113
         and report["original_compile_members_per_role"] == {"vm": 18, "account_transaction": 18}
         and report["future_graph_arguments"] == expected_arguments,
         "complete actual restorer input/output/next-command contract")
    for name in ("project_processes", "compiler_calls", "linker_calls",
                 "HIA_calls", "native_entries", "ref_updates"):
        need(type(report[name]) is int and report[name] == 0, "data-only restorer scope: " + name)
    need(report["runtime_qualified"] is False and report["stack_qualified"] is False
         and report["graph_invoked"] is False and report["full_linux_acceptance"] == "HOLD"
         and report["all_original_input_bytes_reread"] is True
         and report["all_restored_bytes_and_modes_reread"] is True
         and report["original_report_JSON_bytes_modified"] is False
         and report["original_object_or_linker_bytes_modified"] is False
         and report["graph_source"] == identity(saved[GRAPH_SOURCE])
         and report["parent_graph_report"] == descriptor["original_parent_graph_report"]
         and report["parent_graph_independent_review"] == identity(saved[PARENT_REVIEW]),
         "unchanged originals and no restoration-time qualification promotion")
    need(set(report["original_archives"]) ==
             {"parent_a", "parent_b", "parent_other", "vm", "account_transaction"}
         and report["single_global_decompressed_tar_bytes"] == ORIGINAL_FIVE_TAR_BYTES
         and report["single_global_saved_bytes_before_report"] ==
             sum(row["bytes"] for row in planned.values())
         and report["global_tar_budget"] == MAX_ARCHIVE_BYTES
         and report["limits"] == {
             "member_bytes": MAX_MEMBER_BYTES, "members_per_archive": MAX_ARCHIVE_FILES,
             "all_decompressed_tar_bytes": MAX_ARCHIVE_BYTES,
             "whole_restored_tree_bytes": MAX_ARCHIVE_BYTES},
         "five complete archives share the original unexpanded byte limits")
    expected = {**planned, "report.json": {**identity(raw), "mode": 0o600}}
    names = set()
    for path in directory.rglob("*"):
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)),
             "ordinary data restoration entries only")
        if stat.S_ISREG(info.st_mode):
            name = path.relative_to(directory).as_posix()
            need(name in expected and name not in names
                 and {**identity(read(path)), "mode": stat.S_IMODE(info.st_mode)} == expected[name],
                 "all173 originals equal their fixed initial byte and mode identity")
            names.add(name)
    need(names == set(expected), "complete173 restored regular paths")
    for path in RESTORER_INPUT_PATHS:
        need(read(run / "inputs" / path) == saved[path], "original data input reread after restoration")
    return {"restored/" + name: row for name, row in expected.items()}, raw, {
        "original_report": identity(raw), "restored_files": 173,
        "original_inputs": expected_inputs, "complete_archives": 5,
        "complete_original_compile_members": {"vm": 18, "account_transaction": 18},
        "single_global_decompressed_tar_bytes": ORIGINAL_FIVE_TAR_BYTES,
        "new_project_processes": 0, "all_original_bytes_and_modes_preserved": True}


def save_original_mode(path, raw, mode):
    need(mode in (0o500, 0o600), "restored inputs are inert original data modes")
    save(path, raw)
    try:
        path.chmod(mode)
        need(read(path) == raw and stat.S_IMODE(path.stat().st_mode) == mode,
             "whole original byte and mode readback")
    except BaseException as error:
        remove_created(path, error, "remove incomplete original-mode copy")
        raise


def observe_environment(saved, run):
    preflight = exact_json(saved[PREFLIGHT_REPORT])
    need(os.environ.get("DECLARED_CONTAINER") == CONTAINER, "fixed original preflight container")
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        need(not os.environ.get(variable), "no inherited loader override: " + variable)
    preload = Path("/etc/ld.so.preload")
    need(not preload.exists() and not preload.is_symlink(), "no system preload override")
    expected = {path: row for path, row in preflight["inputs"].items()
                if not path.startswith("/__w/")}
    need(len(expected) == 26 and len({row["resolved_path"] for row in expected.values()}) == 16,
         "exact historical environment path and canonical-file shape")
    captured, canonical, total = {}, {}, 0
    for requested, old in sorted(expected.items()):
        path = Path(requested)
        need(path.is_absolute() and path.resolve(strict=True).as_posix() == old["resolved_path"],
             "same fixed canonical dependency/configuration path")
        resolved = Path(old["resolved_path"])
        raw = read(resolved)
        info = resolved.stat()
        need(len(raw) <= ENVIRONMENT_MAX_FILE_BYTES
             and stat.S_IMODE(info.st_mode) == old["original_mode"],
             "bounded original dependency data and original filesystem mode")
        total += len(raw)
        need(total <= ENVIRONMENT_MAX_TOTAL_BYTES, "original preflight aggregate byte cap")
        if requested == "/var/lib/dpkg/status":
            packages = package_inventory(raw)
        else:
            need(identity(raw) == exact_id(old["identity"]),
                 "same complete historical linker/library/configuration bytes: " + requested)
        value = canonical.setdefault(old["resolved_path"], {
            "raw": raw, "identity": identity(raw), "mode": old["original_mode"]})
        need(value["raw"] == raw and value["mode"] == old["original_mode"],
             "all canonical path aliases read identical original bytes")
        captured[requested] = {
            "raw": raw, "identity": identity(raw), "canonical": old["resolved_path"],
            "mode": old["original_mode"],
            "original_preflight_identity": old["identity"],
            "package_status_current_observation": requested == "/var/lib/dpkg/status"}
    probe_before = {}
    for name, exists in preflight["dependency_path_probes"].items():
        value = Path(name).exists()
        need(value is exists, "same fixed dependency-path availability: " + name)
        probe_before[name] = value
    config_paths = [str(path) for path in sorted(Path("/etc/ld.so.conf.d").glob("*.conf"))]
    need(config_paths == preflight["ld_config_files"], "same entire ld configuration file set")
    need(all(packages[name] == preflight["installed_packages"][name]
             for name in PACKAGE_VERSIONS),
         "same twelve installed package versions and architectures")
    files = {}
    for index, (path, item) in enumerate(sorted(canonical.items())):
        name = "environment/raw/" + str(index).zfill(2) + ".bin"
        save(run / name, item["raw"])
        files[name] = {**item["identity"], "mode": 0o600}
    setup = Path(os.environ["RUNNER_TEMP"]) / ENVIRONMENT_DIRECTORY_NAME
    setup_inventory = inventory(setup)
    need(set(setup_inventory) == set(SETUP_NAMES)
         and all(row["mode"] == 0o600 for row in setup_inventory.values()),
         "complete seven original package-setup files, mode0600")
    setup_raw = {name: read(setup / name) for name in SETUP_NAMES}
    install = ["apt-get", "install", "-y", "--no-install-recommends"] + [
        name + "=" + value for name, value in sorted(PACKAGE_VERSIONS.items())]
    need(setup_raw["update.argv.txt"] == b"apt-get update\n"
         and setup_raw["install.argv.txt"] == ("\n".join(install) + "\n").encode("ascii")
         and setup_raw["step.exit"] == b"0\n",
         "actual successful exact-package setup and its complete original argv")
    for name, raw in setup_raw.items():
        need(identity(raw) == exact_id(setup_inventory[name]), "stable setup original")
        destination = "environment/setup/" + name
        save(run / destination, raw)
        files[destination] = {**identity(raw), "mode": 0o600}
    note = {
        "schema": "heptakernel.original98-link-environment-observation.v1",
        "status": "EXACT_ENVIRONMENT_BYTES_OBSERVED_LINK_NOT_RUN",
        "container": CONTAINER, "fixed_package_versions": PACKAGE_VERSIONS,
        "installed_packages": packages,
        "fixed_preflight_report": identity(saved[PREFLIGHT_REPORT]),
        "fixed_preflight_root_custody": identity(saved[PREFLIGHT_ROOT_REVIEW]),
        "requested_paths": {name: {key: value for key, value in row.items() if key != "raw"}
                            for name, row in captured.items()},
        "canonical_files": {path: {key: value for key, value in row.items() if key != "raw"}
                            for path, row in canonical.items()},
        "path_probes": probe_before, "ld_configuration_files": config_paths,
        "system_preload_absent": True,
        "current_package_status_recorded_without_claiming_old_whole_status_bytes": True,
        "raw_environment_original_modes_recorded_inert_copies_mode0600": True,
        "all_seven_setup_original_files": {name: identity(raw) for name, raw in setup_raw.items()},
        "original26_requested_payload_bytes": total,
        "canonical_file_count": len(canonical), "canonical_payload_bytes": sum(
            len(row["raw"]) for row in canonical.values()),
        "actual_loader_resolution_observed": False, "linker_invocations": 0}
    raw = serialized(note)
    save(run / "environment/observation.json", raw)
    files["environment/observation.json"] = {**identity(raw), "mode": 0o600}
    need(len(files) == 24, "16 whole canonical files plus seven setup originals and one observation")
    return files, {"captured": captured, "probes": probe_before, "configs": config_paths,
                   "setup": setup_raw, "setup_root": setup, "setup_inventory": setup_inventory}, raw


def reread_environment(state):
    for variable in ("LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"):
        need(not os.environ.get(variable), "loader override remained absent: " + variable)
    need(not Path("/etc/ld.so.preload").exists() and not Path("/etc/ld.so.preload").is_symlink(),
         "system preload remained absent")
    for requested, row in state["captured"].items():
        path = Path(requested)
        need(path.resolve(strict=True).as_posix() == row["canonical"],
             "original environment path remained exact")
        resolved = Path(row["canonical"])
        need(read(resolved) == row["raw"]
             and stat.S_IMODE(resolved.stat().st_mode) == row["mode"],
             "whole original environment bytes and mode finally reread")
    need({name: Path(name).exists() for name in state["probes"]} == state["probes"]
         and [str(path) for path in sorted(Path("/etc/ld.so.conf.d").glob("*.conf"))] == state["configs"],
         "all path probes and entire configuration set remained exact")
    need(inventory(state["setup_root"]) == state["setup_inventory"],
         "complete original setup directory and modes remained unchanged")
    for name, raw in state["setup"].items():
        need(read(state["setup_root"] / name) == raw, "original package setup bytes finally reread")


def run_phase(phase, run, saved, report):
    need(phase in ("restore", "graph"), "only one data-restoration and one original graph phase")
    source_name = RESTORER_SOURCE if phase == "restore" else GRAPH_SOURCE
    source_path = run / "inputs" / source_name
    need(read(source_path) == saved[source_name], "same exact child source bytes immediately before start")
    if phase == "restore":
        arguments = [
            "--source-root", str(run / "inputs"),
            "--vm-archive", str(run / "inputs" / SOURCE_ROLES["vm_archive"]),
            "--account-transaction-archive", str(run / "inputs" / SOURCE_ROLES["account_transaction_archive"]),
            "--vm-review", str(run / "inputs" / SOURCE_ROLES["vm_review"]),
            "--account-transaction-review", str(run / "inputs" / SOURCE_ROLES["account_transaction_review"]),
            "--graph-source", str(run / "inputs" / GRAPH_SOURCE),
            "--output", str(run / "restored")]
    else:
        arguments = [
            "--source-root", str(run / "restored/sources"),
            "--parent-graph-directory", str(run / "restored/parent-graph"),
            "--parent-review", str(run / "restored/reviews/parent-98.json"),
            "--vm-compile-directory", str(run / "restored/compiled/vm"),
            "--vm-review", str(run / "restored/reviews/vm.json"),
            "--account-transaction-compile-directory", str(run / "restored/compiled/account_transaction"),
            "--account-transaction-review", str(run / "restored/reviews/account_transaction.json"),
            "--output", str(run / "graph")]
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
    start_raw = serialized({"schema": "heptakernel.vm-stat-account-linked99-invocation-start.v1",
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
        result = {"schema": "heptakernel.vm-stat-account-linked99-invocation-result.v1",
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


def make_groups(run, saved, descriptor, planned):
    parent = ["restored/" + name for name in sorted(planned) if name.startswith("parent-graph/")]
    rest_other = ["restored/" + name for name in sorted(planned) if not name.startswith("parent-graph/")]
    rest_other.append("restored/report.json")
    copies = graph_copy_plan(run, descriptor)
    objects = ["graph/objects/" + label + ".o" for label in GRAPH_OBJECT_LABELS]
    graph_other = ["graph/" + name for name in sorted(copies) if not name.startswith("objects/")]
    graph_other += ["graph/analysis.elf", "graph/link.stdout", "graph/link.stderr", "graph/report.json"]
    groups = {
        "source-inputs": ["inputs/" + name for name in sorted(saved)],
        "restored-parent-a": parent[:64],
        "restored-parent-b": parent[64:],
        "restored-other": rest_other,
        "environment": (["environment/raw/" + str(index).zfill(2) + ".bin" for index in range(16)]
                        + ["environment/setup/" + name for name in SETUP_NAMES]
                        + ["environment/observation.json"]),
        "graph-objects-a": objects[:64],
        "graph-objects-b": objects[64:],
        "graph-other": graph_other,
        "invocations": ["invocations/" + phase + "." + suffix
                        for phase in ("restore", "graph")
                        for suffix in ("start.json", "result.json", "stdout", "stderr")],
    }
    need([len(names) for names in groups.values()] == [30, 64, 49, 60, 24, 64, 35, 60, 8],
         "fixed nine groups, each at most96 original members")
    names = [checked_name(name) for values in groups.values() for name in values]
    need(len(names) == len(set(names)) == RAW_PRE_PARENT_COUNT
         and all(len(values) <= MAX_ARCHIVE_FILES for values in groups.values()),
         "complete394 pre-parent paths without overlap or per-archive cap expansion")
    return groups


def raw_run_inventory(run, groups):
    need(run.is_dir() and not run.is_symlink(), "regular run root")
    allowed = {name for values in groups.values() for name in values} | {"report.json"}
    allowed_directories = set()
    for name in allowed:
        for parent in PurePosixPath(name).parents:
            if parent.as_posix() != ".":
                allowed_directories.add(parent.as_posix())
    observed = set()
    for path in sorted(run.rglob("*")):
        relative = path.relative_to(run).as_posix()
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "reject every symlink or special entry, including FIFO/socket/device")
        if stat.S_ISDIR(info.st_mode):
            need(relative in allowed_directories, "no undeclared empty or populated directory")
        else:
            need(relative in allowed and relative not in observed, "only declared original file roles")
            observed.add(relative)
    result, total = {}, 0
    for label, names in groups.items():
        group_total = 0
        need(len(names) <= MAX_ARCHIVE_FILES, "original group count cap")
        for name in names:
            if name not in observed:
                continue
            path = run / name
            raw = read(path)
            group_total += len(raw)
            need(group_total <= MAX_ARCHIVE_BYTES, "original per-group byte cap")
            result[name] = {**identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
            total += len(raw)
    if "report.json" in observed:
        raw = read(run / "report.json")
        result["report.json"] = {
            **identity(raw), "mode": stat.S_IMODE((run / "report.json").stat().st_mode)}
        total += len(raw)
    need(set(result) == observed and len(result) <= RAW_WITH_PARENT_COUNT and total <= MAX_ARCHIVE_BYTES,
         "complete logical inventory and unchanged global128MiB cap")
    return result


def graph_copy_plan(run, descriptor):
    restored = run / "restored"
    copies = {}
    def add(name, original, mode=0o600):
        checked_name(name)
        need(name not in copies and mode in (0o500, 0o600), "unique graph original-copy role")
        copies[name] = {"path": original, "mode": mode}
    need(len(GRAPH_OBJECT_LABELS) == len(set(GRAPH_OBJECT_LABELS)) == 99,
         "all99 original object roles")
    for label in GRAPH_OBJECT_LABELS:
        need(re.fullmatch(r"[A-Za-z0-9_-]+", label), "safe fixed object label")
        original = restored / "parent-graph/objects" / (label + ".o")
        if label == "brk-mlock-account-vm-frame":
            original = restored / "compiled/vm/candidate.o"
        elif label == "vm-account-transaction":
            original = restored / "compiled/account_transaction/candidate.o"
        add("objects/" + label + ".o", original)
    for role, packet in descriptor["original_packets"].items():
        stem = "vm" if role == "vm" else "account-transaction"
        add("inputs/" + stem + "-compile-report.json", restored / "compiled" / role / "report.json")
        add("inputs/" + stem + "-compile-independent-review.json", restored / "reviews" / (role + ".json"))
        for name, row in packet["original_files_before_report"].items():
            add("compile-evidence/" + role + "/" + name,
                restored / "compiled" / role / name, row["mode"])
    add("inputs/parent-98-report.json", restored / "parent-graph/report.json")
    add("inputs/parent-98-independent-review.json", restored / "reviews/parent-98.json")
    add("inputs/retired/brk-mlock-stack-vm-frame.o",
        restored / "parent-graph/objects/brk-mlock-stack-vm-frame.o")
    add("inputs/adapter.py", run / "inputs" / GRAPH_SOURCE)
    add("inputs/linker", Path(LINKER))
    for path in GRAPH_FROZEN_PATHS:
        add("inputs/frozen/" + path, restored / "sources" / path)
    need(len(copies) == 155 and sum(row["mode"] == 0o500 for row in copies.values()) == 2,
         "99 original objects plus56 complete snapshots, including two inert original0500 files")
    return copies


def verify_graph(run, saved, descriptor, restored_files, copies):
    directory = run / "graph"
    restored = run / "restored"
    raw_report = read(directory / "report.json")
    report = exact_json(raw_report)
    parent_raw = read(restored / "parent-graph/report.json")
    parent = exact_json(parent_raw)
    need(identity(parent_raw) == descriptor["original_parent_graph_report"]
         and report["schema"] == "heptakernel.vm-stat-account-linked-analysis-graph.v1"
         and report["status"] == "PASS"
         and report["candidate_object_count"] == 99
         and report["retained_prior_objects"] == 97
         and report["retained_accounting_objects"] == 2
         and report["replaced_prior_objects"] == 1 and report["appended_objects"] == 1
         and report["unique_exports"] == 111 and report["import_record_count"] == 96
         and report["actual_external_CALL_relocations"] == 136
         and report["actual_static_linker_calls"] == 1,
         "one actual original link and the complete99/111/96/136 graph")
    for name in ("compiler_calls", "subject_entries", "provider_entries",
                 "native_prelink_entries", "native_libraries_loaded", "guest_executions",
                 "source_model_entries"):
        need(type(report[name]) is int and report[name] == 0, "original graph scope zero: " + name)
    for name in ("assembly_object_included", "whole_assembly_callsite_binding",
                 "current_task_authority_qualified", "physical_transactions_qualified",
                 "full_integrated_stack_proved", "runtime_activation",
                 "actual_runtime_shadow_stack_config_selected",
                 "live_MM_counter_capture_or_publication_qualified",
                 "mapping_scalar_objects_included", "old_98_image_linked_again",
                 "candidate_native_stack_bound_measured", "original_profile_gates_changed"):
        need(report[name] is False, "new graph scope remains conditional: " + name)
    need(report["full_linux_acceptance"] == "HOLD"
         and report["accounting_profiles_alternative_not_joint_updates"] is True
         and report["linked_accounting_profile"] == "disabled"
         and report["all_inputs_reread"] is True
         and report["all_snapshots_final_whole_byte_reread"] is True
         and report["undefined_imports"] == [] and report["duplicate_exports"] == []
         and report["graph_parent"] == identity(parent_raw)
         and report["graph_parent_review"] == identity(saved[PARENT_REVIEW])
         and report["terminal_byte_bindings"] == parent["terminal_byte_bindings"],
         "unchanged original qualification boundary and exact parent/terminal attribution")
    original_inputs, original_modes = {}, {}
    def input_identity(path, wanted, mode=None):
        raw = read(path)
        need(identity(raw) == exact_id(wanted), "original graph input remains exact: " + str(path))
        original_inputs[str(path)] = identity(raw)
        if mode is not None:
            need(stat.S_IMODE(path.stat().st_mode) == mode, "original graph input mode")
            original_modes[str(path)] = mode
        return raw
    input_identity(run / "inputs" / GRAPH_SOURCE, identity(saved[GRAPH_SOURCE]))
    for path in GRAPH_FROZEN_PATHS:
        input_identity(restored / "sources" / path, FIXED_INPUTS[path])
    input_identity(Path(LINKER), identity(read(restored / "parent-graph/inputs/linker")))
    input_identity(restored / "parent-graph/report.json", descriptor["original_parent_graph_report"], 0o600)
    input_identity(restored / "reviews/parent-98.json", identity(saved[PARENT_REVIEW]))
    old_rows = {row["label"]: row for row in parent["candidate_objects"]}
    need(len(old_rows) == 98 and "brk-mlock-stack-vm-frame" in old_rows,
         "all98 original parent roles including retired VM")
    for label, row in old_rows.items():
        input_identity(restored / "parent-graph/objects" / (label + ".o"), row["identity"], 0o600)
    for role, packet in descriptor["original_packets"].items():
        compile_root = restored / "compiled" / role
        compile_raw = input_identity(compile_root / "report.json", packet["report"], 0o600)
        compilation = exact_json(compile_raw)
        input_identity(restored / "reviews" / (role + ".json"), packet["independent_object_review"])
        for name, row in packet["original_files_before_report"].items():
            input_identity(compile_root / name, row, row["mode"])
        binding = descriptor["graph_binding"][role]
        evidence = report["original_e8f_compiler_evidence"][role]
        source_path = SOURCE_ROLES["vm_source" if role == "vm" else "account_source"]
        need(report["original_e8f_compiler_receipts"][role] == binding["report"]
             and report["independent_object_reviews"][role] == binding["review"]
             and report["original_e8f_object_observations"][role] == compilation["metadata"]
             and evidence["source"] == FIXED_INPUTS[source_path]
             and evidence["original_compiler"] == FIXED_INPUTS[SOURCE_ROLES["compiler"]]
             and evidence["configuration"] == binding["configuration"]
             and evidence["workflow"] == binding["workflow"]
             and evidence["source_commit"] == binding["source_commit"]
             and evidence["run_id"] == binding["run_id"]
             and evidence["run_attempt"] == binding["run_attempt"]
             and evidence["commands"] == compilation["commands"]
             and evidence["original_files_before_report"] == packet["original_files_before_report"]
             and evidence["all_seventeen_original_files_reread_with_original_modes"] is True
             and evidence["original_reports_reserialized"] is False,
             "both full original compile packet lineages, not new compiler calls")
    need(len(original_inputs) == 153 and len(original_modes) == 135
         and report["original_inputs"] == original_inputs
         and report["original_input_modes"] == original_modes,
         "complete153 actual child inputs and135 original mode assertions")
    order = ["brk-mlock-account-vm-frame" if row["label"] == "brk-mlock-stack-vm-frame"
             else row["label"] for row in parent["candidate_objects"]] + ["vm-account-transaction"]
    need(order == GRAPH_OBJECT_LABELS
         and [row["label"] for row in report["candidate_objects"]] == order
         and report["exact_prior_role_order_preserved_except_one_replacement_label"] is True
         and report["transaction_object_appended_after_original_roles"] is True,
         "original97 ordering, one replacement and final appended transaction")
    for row in report["candidate_objects"]:
        label = row["label"]
        expected_id = identity(read(copies["objects/" + label + ".o"]["path"]))
        need(row["identity"] == expected_id, "entire ordered object identity: " + label)
        if label in old_rows:
            need(all(row[key] == old_rows[label][key] for key in ("identity", "text", "exports", "metadata")),
                 "all original retained object observation fields: " + label)
    need(len(report["retired_objects"]) == 1
         and report["retired_objects"][0]["label"] == "brk-mlock-stack-vm-frame"
         and report["retired_objects"][0]["identity"] == old_rows["brk-mlock-stack-vm-frame"]["identity"]
         and len(report["bound_object_texts"]) == 99
         and len(report["bound_CALL_relocations"]) == 136
         and len(report["import_bindings"]) == 96,
         "one preserved retired object and full original typed/text/CALL inventory")
    expected, snapshot_ids, snapshot_modes = {}, {}, {}
    for name, item in copies.items():
        original = read(item["path"])
        copied = directory / name
        need(read(copied) == original
             and stat.S_IMODE(copied.stat().st_mode) == item["mode"],
             "complete original graph copy bytes and mode: " + name)
        expected[name] = {**identity(original), "mode": item["mode"]}
        if not name.startswith("objects/"):
            snapshot_ids[str(copied)] = identity(original)
            snapshot_modes[str(copied)] = item["mode"]
    need(len(snapshot_ids) == 56 and report["original_snapshots"] == snapshot_ids
         and report["original_snapshot_modes"] == snapshot_modes,
         "all56 nested original snapshots remain complete and mode-preserving")
    image_raw = read(directory / "analysis.elf")
    need(identity(image_raw) == report["image"]
         and report["nonexecutable_GNU_stack"] is True
         and report["whole_original_text_bound_except_declared_CALL_operands"] is True
         and report["whole_metadata_concatenation_preserved"] is True
         and report["linker_padding_instruction_semantics_checked"] is False,
         "original graph byte checks; independent actual image review still pending")
    expected["analysis.elf"] = {**identity(image_raw), "mode": 0o600}
    commands = report["commands"]
    expected_argv = [LINKER, "-shared", "--no-undefined", "-Bsymbolic", "-z", "noexecstack",
                     "-e", "0", "-o", str(directory / "analysis.elf")] + [
                         str(directory / "objects" / (label + ".o")) for label in GRAPH_OBJECT_LABELS]
    need(len(commands) == 1 and commands[0]["started"] is True
         and commands[0]["exit_code"] == 0 and commands[0]["argv"] == expected_argv
         and commands[0]["cwd"] == str(directory)
         and commands[0]["environment"] == {"PATH": "", "LC_ALL": "C"}
         and commands[0]["timeout_seconds"] == 60,
         "one unchanged original linker command, path, timeout and empty PATH")
    for stream in ("stdout", "stderr"):
        raw = read(directory / ("link." + stream))
        need(identity(raw) == commands[0][stream], "whole original linker stream")
        expected["link." + stream] = {**identity(raw), "mode": 0o600}
    need(len(expected) == 158 and report["artifacts"] == expected,
         "all158 actual pre-report artifacts and original modes")
    expected["report.json"] = {**identity(raw_report), "mode": 0o600}
    observed = set()
    for path in directory.rglob("*"):
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)), "ordinary graph entries")
        if stat.S_ISREG(info.st_mode):
            name = path.relative_to(directory).as_posix()
            need(name in expected and name not in observed
                 and {**identity(read(path)), "mode": stat.S_IMODE(info.st_mode)} == expected[name],
                 "all159 final graph bytes and modes")
            observed.add(name)
    need(observed == set(expected) and len(expected) == 159, "complete actual graph output shape")
    for name, wanted in restored_files.items():
        path = run / name
        need(identity(read(path)) == exact_id(wanted)
             and stat.S_IMODE(path.stat().st_mode) == wanted["mode"],
             "all173 original restored bytes and modes unchanged after link")
    return {"graph/" + name: row for name, row in expected.items()}, raw_report, {
        "original_report": identity(raw_report), "image": identity(image_raw),
        "objects": 99, "exports": 111, "imports": 96, "external_CALLs": 136,
        "original_static_linker_calls": 1, "original_outputs": 159,
        "actual_graph_input_paths": 153, "actual_graph_input_mode_assertions": 135,
        "all_original_graph_bytes_and_modes_preserved": True,
        "new_independent_image_review": None, "inspector_or_Analyzer_called": False}


def checked_payload_budget(files, environment_state, saved):
    """Charge all explicit output, checkout and setup copies, TARs and environment aliases."""
    raw_payload = sum(row["bytes"] for row in files.values())
    need(len(saved) == SOURCE_INPUT_COUNT, "complete original checkout role count for byte budget")
    checkout_bytes = sum(len(raw) for raw in saved.values())
    setup_root = Path(os.environ["RUNNER_TEMP"]) / ENVIRONMENT_DIRECTORY_NAME
    setup_originals = inventory(setup_root)
    need(set(setup_originals) == set(SETUP_NAMES)
         and all(row["mode"] == 0o600 for row in setup_originals.values()),
         "all seven external original setup files included in the same global byte budget")
    setup_bytes = sum(row["bytes"] for row in setup_originals.values())
    alias_bytes = 0
    if environment_state is not None:
        need(setup_originals == environment_state["setup_inventory"],
             "external setup originals still equal their first complete observation")
        rows = environment_state["captured"].values()
        requested = sum(row["identity"]["bytes"] for row in rows)
        by_canonical = {}
        for row in environment_state["captured"].values():
            prior = by_canonical.setdefault(row["canonical"], row["identity"])
            need(prior == row["identity"], "all environment aliases retain their whole identity")
        canonical = sum(row["bytes"] for row in by_canonical.values())
        alias_bytes = requested - canonical
        need(alias_bytes >= 0, "nonnegative exact environment alias charge")
    charged = (raw_payload + checkout_bytes + setup_bytes
               + ORIGINAL_FIVE_TAR_BYTES + alias_bytes)
    need(charged <= MAX_ARCHIVE_BYTES,
         "unchanged128MiB cap includes output, checkout, setup, five original TARs and aliases")
    return {"logical_file_payload_bytes": raw_payload,
            "additional_checkout_original_bytes": checkout_bytes,
            "additional_checkout_original_file_roles": len(saved),
            "additional_external_setup_original_bytes": setup_bytes,
            "additional_external_setup_original_file_roles": len(setup_originals),
            "additional_five_complete_original_TAR_charge_bytes": ORIGINAL_FIVE_TAR_BYTES,
            "additional_environment_alias_charge_bytes": alias_bytes,
            "charged_total_bytes": charged, "global_cap_bytes": MAX_ARCHIVE_BYTES,
            "unused_bytes": MAX_ARCHIVE_BYTES - charged}


def output_tree_readback(output, expected, environment_state, saved):
    """Close every actual task file, including the inert group-packing copies."""
    need(output.is_dir() and not output.is_symlink(), "regular task output root")
    need(len(expected) <= PHYSICAL_TASK_FILE_COUNT, "fixed complete successful task-file universe")
    directories, observed = set(), set()
    for name in expected:
        checked_name(name)
        directories.update(parent.as_posix() for parent in PurePosixPath(name).parents
                           if parent.as_posix() != ".")
    for path in sorted(output.rglob("*")):
        name = path.relative_to(output).as_posix()
        info = path.lstat()
        need(not path.is_symlink()
             and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
             "every task entry must be an ordinary directory or file")
        if stat.S_ISDIR(info.st_mode):
            need(name in directories, "no unrecorded task directory")
        else:
            need(name in expected and name not in observed, "exact task file names")
            raw = read(path)
            need(identity(raw) == exact_id(expected[name])
                 and stat.S_IMODE(info.st_mode) == expected[name]["mode"],
                 "all complete task bytes and modes match their initial identities")
            observed.add(name)
    need(observed == set(expected), "no missing task file")
    return checked_payload_budget(expected, environment_state, saved)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    need(TRANSPORT_MODE == "artifact-only-v1", "fixed separately reviewed artifact transport")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize and __debug__, "invoke Python -I -S -B")
    need(sys.version_info[:3] == (3, 13, 5), "same explicit original preflight Python version")
    need(os.environ.get("GITHUB_REPOSITORY") == "TrillionniumFoundation/HeptaKernel"
         and os.environ.get("GITHUB_REF") == "refs/heads/codex/hia-shared-vm-8180"
         and os.environ.get("GITHUB_EVENT_NAME") == "push"
         and re.fullmatch(r"[0-9a-f]{40}", os.environ.get("GITHUB_SHA", "")),
         "fixed development branch and push event")
    saved, descriptor, restored_plan, qualification = source_inputs()
    temporary = Path(os.environ["RUNNER_TEMP"])
    need(temporary.is_absolute() and temporary.is_dir() and not temporary.is_symlink()
         and temporary.resolve(strict=True) == temporary, "original writable runner temporary root")
    output = args.output.absolute()
    need(output == temporary / OUTPUT_DIRECTORY_NAME
         and not output.exists() and not output.is_symlink()
         and not output.is_relative_to(ROOT) and not ROOT.is_relative_to(output),
         "fresh fixed RUNNER_TEMP output separate from the checkout")
    groups = make_groups(output / "run", saved, descriptor, restored_plan)
    copies = graph_copy_plan(output / "run", descriptor)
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
        "planned_data_restorer_children": 1, "actual_data_restorer_processes": None,
        "planned_original_graph_children": 1, "planned_original_static_linker_calls": 1,
        "actual_original_static_linker_calls": None,
        "raw_original_restoration_result_verified": False,
        "raw_original_graph_result_verified": False,
        "compiler_processes": 0, "author_processes": 0, "bootstrap_processes": 0,
        "HIA_model_processes": 0, "new_HIA_validator_or_interpreter": False,
        "saved_numeric_reviewer_processes": 0,
        "objdump_processes": 0, "Analyzer_calls": 0, "inspector_processes": 0,
        "native_subject_entries": 0, "provider_entries": 0,
        "native_subject_libraries_loaded": 0, "native_prelink_entries": 0,
        "guest_entries": 0, "runtime_activation": False,
        "candidate_stack_bounds_measured": False, "full_linux_acceptance": "HOLD",
        "independent_image_review": None, "post_link_inspection": None,
        "thirteen_root_stack_analysis": None,
        "original_source_PROFILE_readers_allowlist_or_limits_changed": False,
        "runtime_source_patching_performed": False,
        "original_JSON_or_object_bytes_reserialized": False,
        "system_linker_or_library_replaced_by_collector": False,
        "environment_inventory_does_not_prove_loader_selection": True,
        "transport_mode": TRANSPORT_MODE,
        "status_scope": "original-static-link-local-bytes-before-external-image-review-and-transport",
        "remote_artifact_custody_complete": False,
        "successful_upload_and_external_full_readback_required": True,
        "fixed_raw_groups": groups,
    }
    phase_raw, restoration_raw, environment_raw, graph_raw = {}, None, None, None
    restored_files, environment_files, graph_files = None, None, None
    environment_state, expected_artifacts = None, None
    transport_created, packet_receipt_created = False, False
    try:
        for name, raw in saved.items():
            save(run / "inputs" / name, raw)
        environment_files, environment_state, environment_raw = observe_environment(saved, run)
        report["original_environment_observation"] = identity(environment_raw)
        report["environment_artifacts"] = environment_files
        initial = {"inputs/" + name: {**identity(raw), "mode": 0o600} for name, raw in saved.items()}
        initial.update(environment_files)
        need(len(initial) == 54 and raw_run_inventory(run, groups) == initial,
             "30 exact sources plus24 environment originals before either child")
        report["before_restoration_payload_budget"] = checked_payload_budget(initial, environment_state, saved)
        reread_environment(environment_state)
        phase_raw.update(run_phase("restore", run, saved, report))
        report["actual_data_restorer_processes"] = report["phases"]["restore"]["process_starts"]
        restored_files, restoration_raw, restoration_checked = verify_restoration(
            run, saved, descriptor, restored_plan)
        report["original_restoration_report"] = identity(restoration_raw)
        report["restoration_checks"] = restoration_checked
        report["restored_original_artifacts"] = restored_files
        report["raw_original_restoration_result_verified"] = True
        before_graph = {**initial, **restored_files}
        before_graph.update({"invocations/" + name: {**identity(raw), "mode": 0o600}
                             for name, raw in phase_raw.items()})
        need(len(before_graph) == 231 and len(phase_raw) == 4
             and raw_run_inventory(run, groups) == before_graph,
             "30 sources,24 environment,173 originals and4 restoration observations before link")
        report["before_graph_payload_budget"] = checked_payload_budget(before_graph, environment_state, saved)
        reread_environment(environment_state)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "all original source/evidence bytes immediately before the graph")
        for name, wanted in restored_files.items():
            path = run / name
            need(identity(read(path)) == exact_id(wanted)
                 and stat.S_IMODE(path.stat().st_mode) == wanted["mode"],
                 "all173 restored original byte/mode baselines immediately before graph")
        phase_raw.update(run_phase("graph", run, saved, report))
        graph_files, graph_raw, graph_checked = verify_graph(
            run, saved, descriptor, restored_files, copies)
        report["original_graph_checks"] = graph_checked
        report["original_graph_report"] = identity(graph_raw)
        report["original_graph_image"] = graph_checked["image"]
        report["original_graph_artifacts"] = graph_files
        report["raw_original_graph_result_verified"] = True
        report["actual_original_static_linker_calls"] = 1
        need(set(report["phases"]) == {"restore", "graph"}
             and all(row["spawn_attempts"] == row["process_starts"] == 1
                     and row["command"]["exit_code"] == 0 for row in report["phases"].values()),
             "exactly one data restorer then one original graph child, without retries")
        reread_environment(environment_state)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "complete original input and saved copy finally reread")
        for name, raw in phase_raw.items():
            need(read(run / "invocations" / name) == raw, "complete original phase observation")
        expected_artifacts = {**initial, **restored_files, **graph_files}
        expected_artifacts.update({
            "invocations/" + name: {**identity(raw), "mode": 0o600}
            for name, raw in phase_raw.items()})
        need(len(graph_files) == 159 and len(restored_files) == 173 and len(phase_raw) == 8
             and len(expected_artifacts) == RAW_PRE_PARENT_COUNT
             and raw_run_inventory(run, groups) == expected_artifacts,
             "all394 original pre-parent paths retain their first-checked bytes and modes")
        report.update(
            status="LOCAL_STATIC_LINK_CHECKS_PASS",
            all_source_environment_input_and_output_bytes_reread=True,
            original_reports_preserved_without_reserialization=True,
            exactly_one_original_static_linker_invocation_verified=True,
            exactly_one_data_restorer_invocation_verified=True,
            artifacts_excluding_ci_report=expected_artifacts,
            original_logical_budget_before_parent=checked_payload_budget(
                expected_artifacts, environment_state, saved))
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified link CI PASS before secondary I/O")
        report.update(status="FAIL",
                      error={"type": type(error).__name__, "message": str(error),
                             "notes": list(getattr(error, "__notes__", ()))},
                      report_cleanup_error=cleanup)
        restore_phase = report["phases"].get("restore")
        report["actual_data_restorer_processes"] = (
            restore_phase["process_starts"] if restore_phase is not None else 0)
        # The actual phase record survives failures. A failed/incomplete graph
        # does not establish an ld-call count or rewrite any original receipt.
        report["retained_original_receipts"] = {}
        for name in ("restored/report.json", "environment/observation.json", "graph/report.json"):
            try:
                path = run / name
                if path.exists():
                    report["retained_original_receipts"][name] = identity(read(path))
            except BaseException as secondary:
                report["retained_original_receipts"][name + ":read_error"] = {
                    "type": type(secondary).__name__, "message": str(secondary)}
        try:
            report["partial_artifact_inventory"] = raw_run_inventory(run, groups)
        except BaseException as secondary:
            report["partial_inventory_error"] = {
                "type": type(secondary).__name__, "message": str(secondary)}
    try:
        original_baseline = raw_run_inventory(run, groups)
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(expected_artifacts is not None and original_baseline == expected_artifacts,
                 "all previously verified394 original payloads before evidence layout")
        budget_before_packet = checked_payload_budget(original_baseline, environment_state, saved)
        packet = output / "packet"
        packet.mkdir(mode=0o700)
        packet_baseline, packing_baseline, nested = {}, {}, {}
        direct_names = set(groups["source-inputs"]) | set(groups["invocations"])
        for name, row in original_baseline.items():
            if name in direct_names:
                raw = read(run / name)
                need(identity(raw) == exact_id(row) and row["mode"] == 0o600,
                     "direct envelope bytes equal their original identity and mode")
                save(packet / name, raw)
                packet_baseline[name] = dict(row)
        # These are inert copies solely for the unchanged <=96-member archive
        # function. The complete run retains its original paths and modes.
        # Every packing copy is also preserved and included in final custody.
        for label, names in groups.items():
            if label in ("source-inputs", "invocations"):
                continue
            group_baseline = {name: original_baseline[name] for name in names
                              if name in original_baseline}
            if not group_baseline:
                continue
            group_root = output / "groups" / label
            group_root.mkdir(parents=True, mode=0o700)
            for name, row in group_baseline.items():
                raw = read(run / name)
                need(identity(raw) == exact_id(row), "same initial original group bytes")
                save_original_mode(group_root / name, raw, row["mode"])
                packing_baseline["groups/" + label + "/" + name] = dict(row)
            need(inventory(group_root) == group_baseline
                 and len(group_baseline) <= len(names) <= MAX_ARCHIVE_FILES,
                 "complete declared group copies before the original archive function")
            if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
                need(len(group_baseline) == len(names), "every successful group complete")
            compressed, group_manifest, group_manifest_raw = archive(group_root, packet / label)
            need(group_manifest["members"] == group_baseline
                 and inventory(group_root) == group_baseline,
                 "every nested member matches the same original bytes and modes")
            packet_baseline[label + "/evidence.tar.gz"] = {**identity(compressed), "mode": 0o600}
            packet_baseline[label + "/archive-manifest.json"] = {
                **identity(group_manifest_raw), "mode": 0o600}
            nested[label] = {
                "original_run_member_names_preserved": True,
                "regular_members": len(group_baseline),
                "archive": identity(compressed), "manifest": identity(group_manifest_raw),
                "members": group_baseline, "all_original_payloads_full_byte_readback": True}
        need(raw_run_inventory(run, groups) == original_baseline
             and inventory(packet) == packet_baseline,
             "same raw payloads, retained packing copies and outer packet originals")
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(len(original_baseline) == RAW_PRE_PARENT_COUNT and len(packet_baseline) == OUTER_MEMBER_COUNT - 1
                 and len(packing_baseline) == PACKING_COPY_COUNT and len(nested) == 7
                 and set(nested) == set(groups) - {"source-inputs", "invocations"},
                 "seven complete archives plus38 direct originals; original96 cap unchanged")
        report["archive_layout"] = "nine-fixed-groups-seven-nested-outer53-v1"
        report["original_archive_limits_unchanged"] = {
            "maximum_regular_members_per_archive": MAX_ARCHIVE_FILES,
            "maximum_member_bytes": MAX_MEMBER_BYTES,
            "maximum_archive_bytes": MAX_ARCHIVE_BYTES,
            "maximum_log_base64_characters": MAX_LOG_BASE64_CHARS}
        report["nested_data_archives"] = nested
        report["raw_logical_budget_before_parent"] = budget_before_packet
        report["original_logical_payload_files_including_parent"] = len(original_baseline) + 1
        report["inert_retained_packing_copy_files"] = len(packing_baseline)
        report["outer_archive_regular_members"] = len(packet_baseline) + 1
        report["physical_task_file_count_if_successful"] = PHYSICAL_TASK_FILE_COUNT
        report["explicit_job_file_roles_if_successful"] = (
            PHYSICAL_TASK_FILE_COUNT + SOURCE_INPUT_COUNT + len(SETUP_NAMES))
        report["external_checkout_and_setup_originals_charged_separately"] = True
        receipt_raw = serialized(report)
        save(receipt, receipt_raw)
        save(packet / "report.json", receipt_raw)
        packet_receipt_created = True
        parent_identity = {**identity(receipt_raw), "mode": 0o600}
        packet_baseline["report.json"] = parent_identity
        original_final_baseline = {**original_baseline, "report.json": parent_identity}
        need(raw_run_inventory(run, groups) == original_final_baseline
             and inventory(packet) == packet_baseline,
             "same complete parent raw bytes close both original and packet inventories")
        checked_payload_budget(original_final_baseline, environment_state, saved)
        packed, manifest, manifest_raw = archive(packet, output)
        need(manifest["members"] == packet_baseline, "all original outer archive bytes and modes")
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(len(packet_baseline) == OUTER_MEMBER_COUNT and len(original_final_baseline) == RAW_WITH_PARENT_COUNT,
                 "53 outer regular members recover395 original logical paths")
        named = [("archive-manifest.json", manifest_raw), ("run/report.json", receipt_raw)]
        for relative, initial in (
                ("graph/report.json", graph_raw),
                ("restored/report.json", restoration_raw),
                ("environment/observation.json", environment_raw)):
            path = run / relative
            if path.exists():
                retained = read(path)
                if initial is not None:
                    need(retained == initial, "same full original selected log-export bytes")
                named.append(("run/" + relative, retained))
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need([name for name, raw in named] == [
                "archive-manifest.json", "run/report.json", "run/graph/report.json",
                "run/restored/report.json", "run/environment/observation.json"],
                "five complete small originals; full gzip remains mandatory artifact data")
        transport = {
            "schema": "heptakernel.vm-stat-account-linked99-artifact-transport.v1",
            "status": ("ARTIFACT_ONLY_PREPARED" if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS"
                       else "STATIC_LINK_FAILED_ARTIFACT_RETAINED"),
            "transport_mode": TRANSPORT_MODE,
            "source_commit": report["source_commit"], "source_ref": report["source_ref"],
            "local_observation_status": report["status"],
            "raw_original_graph_result_verified": report["raw_original_graph_result_verified"],
            "actual_original_static_linker_calls": report["actual_original_static_linker_calls"],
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
            "observation_stage": "complete-local-original-graph-archive-before-bounded-log-export",
            "successful_run_and_final_summary_required_for_local_prepared_state": True,
            "original_total_log_base64_cap": MAX_LOG_BASE64_CHARS,
            "independent_image_review": None, "inspector": None, "thirteen_root_stack_analysis": None,
            "full_linux_acceptance": "HOLD"}
        transport_raw = serialized(transport)
        save(output / "transport.json", transport_raw)
        transport_created = True
        named.append(("transport.json", transport_raw))
        task_expected = {"run/" + name: row for name, row in original_final_baseline.items()}
        task_expected.update(packing_baseline)
        task_expected.update({"packet/" + name: row for name, row in packet_baseline.items()})
        task_expected.update({
            "evidence.tar.gz": {**identity(packed), "mode": 0o600},
            "archive-manifest.json": {**identity(manifest_raw), "mode": 0o600},
            "transport.json": {**identity(transport_raw), "mode": 0o600}})
        if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS":
            need(len(task_expected) == PHYSICAL_TASK_FILE_COUNT, "exact complete task including all packaging data copies")
        # The physical output directory is also capped globally, including the
        # packing copies and both archive layers; this is stricter than merely
        # checking each <=96-member group independently.
        output_tree_readback(output, task_expected, environment_state, saved)
        planned = export_plan(named)
        for name, raw, encoded in planned:
            publish_original_bytes(name, raw, encoded)
        need(read(output / "evidence.tar.gz") == packed
             and read(output / "archive-manifest.json") == manifest_raw
             and read(receipt) == receipt_raw
             and read(output / "transport.json") == transport_raw,
             "same full raw archive, selected exports and external descriptor after logging")
        need(inventory(packet) == manifest["members"]
             and raw_run_inventory(run, groups) == original_final_baseline,
             "all original logical payloads stable through the complete export")
        output_tree_readback(output, task_expected, environment_state, saved)
        for name, raw in saved.items():
            need(read(safe_path(ROOT, name)) == raw == read(run / "inputs" / name),
                 "last full source/evidence input and saved-copy readback")
        if environment_state is not None:
            reread_environment(environment_state)
        for name, wanted in (restored_files or {}).items():
            path = run / name
            need(identity(read(path)) == exact_id(wanted)
                 and stat.S_IMODE(path.stat().st_mode) == wanted["mode"],
                 "last full173 original restored byte and mode readback")
        print(json.dumps({
            "status": transport["status"], "local_observation_status": report["status"],
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "artifact_upload_and_external_full_readback_required": True,
            "transport": identity(transport_raw), "report": identity(receipt_raw),
            "archive": identity(packed), "outer_archive_regular_members": len(manifest["members"]),
            "original_logical_payload_files": len(original_final_baseline),
            "retained_packing_files": len(packing_baseline), "complete_task_files": len(task_expected),
            "actual_original_static_linker_calls": report["actual_original_static_linker_calls"],
            "raw_original_graph_result_verified": report["raw_original_graph_result_verified"],
            "original_graph_report": report.get("original_graph_report"),
            "original_graph_image": report.get("original_graph_image"),
            "independent_image_review": None, "thirteen_root_stack_analysis": None,
            "compiler_processes": 0, "HIA_model_processes": 0, "objdump_processes": 0,
            "Analyzer_calls": 0, "native_subject_entries": 0}, sort_keys=True), flush=True)
        return 0 if report["status"] == "LOCAL_STATIC_LINK_CHECKS_PASS" else 1
    except BaseException as error:
        cleanup = remove_created(receipt, error, "remove unverified local link receipt before secondary I/O")
        packet_cleanup = (remove_created(output / "packet/report.json", error,
                          "remove our unverified packet receipt copy") if packet_receipt_created else None)
        transport_cleanup = (remove_created(output / "transport.json", error,
                             "remove our unverified transport descriptor") if transport_created else None)
        failure = {
            "schema": "heptakernel.vm-stat-account-linked99-artifact-only-ci-export-failure.v1",
            "status": "FAIL",
            "error": {"type": type(error).__name__, "message": str(error),
                      "notes": list(getattr(error, "__notes__", ()))},
            "report_cleanup_error": cleanup, "packet_receipt_cleanup_error": packet_cleanup,
            "transport_cleanup_error": transport_cleanup,
            "transport_mode": TRANSPORT_MODE, "remote_custody_complete": False,
            "full_archive_required_in_artifact": True,
            "successful_upload_and_external_full_readback_required": True,
            "phases": report["phases"],
            "actual_original_static_linker_calls": report["actual_original_static_linker_calls"],
            "raw_original_graph_result_verified": report["raw_original_graph_result_verified"],
            "original_child_reports_are_historical_and_not_rewritten": True,
            "archive_may_contain_a_pre_export_observation_receipt": True,
            "successful_GitHub_run_and_complete_final_export_required": True,
            "independent_image_review": None, "thirteen_root_stack_analysis": None,
            "compiler_processes": 0, "HIA_model_processes": 0, "objdump_processes": 0,
            "Analyzer_calls": 0, "native_subject_entries": 0, "provider_entries": 0,
            "guest_entries": 0, "runtime_activation": False}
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
