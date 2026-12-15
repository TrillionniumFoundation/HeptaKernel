#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Audit the fixed transition CaseStream as pure ordinary Python data.

MODEL_ONLY_PASS means deterministic model/lifetime self-consistency and complete
saved-byte replay. It is not native, physical, zeroing, commit or syscall credit.
No HIA interpreter, compiler, native test module or guest is imported or run.
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import datetime
import hashlib
import importlib
import json
import os
from pathlib import Path
import resource
import sys
import time
import traceback
import zlib

SCHEMA = "heptakernel.domain-vm-transition-model-audit.v1"
MODEL_COMMIT = "bc618a94e5ef98d178ba30a1626170222ae20324"
PRODUCTION_COMMIT = "f37cafd2a0efbf45219bdc00e879b46dbe684adc"
BASELINE_COMMIT = "743e0b416a26da1823256acf2aef79b146ce9bee"
BASELINE_AUDITOR_SHA256 = "5d66f65f4b26903767d7fe02663a17f67be0adb070e56121f6da396a01afdf3d"
PROTOCOL = "heptakernel.ordinary-retained-lifetime-stream.v1"
SEED_HEX = "b463e11572ff394b832dc936c4509edce09834c2d7568dbf4171d0a9bb12e663"
ALLOWED_STDLIB = {"__future__", "collections", "itertools", "hashlib", "struct"}
EXPECTED_SIZES = {"prepare": (128, 122880, 524288), "validate": (128, 122880, 1048576)}
EXPECTED_CALLS = 6136
EXPECTED_ENTRIES = {"prepare": 1444, "validate": 4692}
EXPECTED_REUSES, EXPECTED_ALLOCATIONS, EXPECTED_ARGUMENTS = 4308, 14100, 18408
EXPECTED_LIFETIMES, EXPECTED_CATEGORIES = 4684, 26
EXPECTED_MAX_ROOTS, EXPECTED_MAX_BYTES = 5, 1294672
EXPECTED_DORMANT_RETIREMENTS, EXPECTED_DORMANT_LIFETIMES = 48, 32
EXPECTED_RETURNS = {
    "0": 2520, "18446744073709551594": 198, "18446744073709551611": 2952,
    "18446744073709551605": 420, "18446744073709551578": 14,
    "18446744073709551521": 24, "18446744073709551541": 8,
}
SCOPE = {
    "model_only": True, "native_compiler_calls": 0, "native_subject_calls": 0,
    "native_library_loads": 0, "guest_entries": 0, "physical_accesses": 0,
    "zeroing_operations": 0, "publications": 0, "live_commits": 0, "syscall_completions": 0,
    "real_addresses_observed": False, "native_allocation_lifetimes_observed": False,
    "host_guards_observed": False, "source_changes_during_execution": False,
    "case_storage_adapter": False, "case_stream_policy_single_traversal": True,
    "generation_internal_model_calls_not_counted_as_native_calls": True,
    "generation_internal_prediction_calls": None, "nested_model_prediction_calls": None,
    "total_internal_model_calls_measured": False, "total_model_predictions": None,
    "explicit_predictions_exclude_generation_and_nested_calls": True,
    "replay_additional_model_predictions": 0, "replay_additional_case_iterations": 0,
    "pending_zero_is_completion": False, "commit_authorized": False,
    "source_relation_independently_proved_by_this_audit": False,
    "live_payload_bound_is_total_RSS_bound": False,
    "runtime_qualified": False, "full_linux_acceptance": "HOLD",
}

EXPECTED_SOURCES = [
    {
        "path": "compatibility/default-task-domain-owner-abi.json",
        "bytes": 25018,
        "sha256": "cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971",
        "git_blob": "038cd035899e3e296e612896e000aaf56e98b92c"
    },
    {
        "path": "compatibility/default-task-domain-paging-abi.json",
        "bytes": 25625,
        "sha256": "1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854",
        "git_blob": "a9259a2e9dc7020c66acae3e3c9b7afe0255b3ba"
    },
    {
        "path": "compatibility/default-task-domain-vm-request-abi.json",
        "bytes": 46211,
        "sha256": "f383bacab745e3d9f9182ffbde82613427bb59be959b24fd3c00775f032d510a",
        "git_blob": "2888869564efa3fa560a466c34dfd858a710a0eb"
    },
    {
        "path": "compatibility/default-task-domain-vm-state-abi.json",
        "bytes": 48638,
        "sha256": "dc7a97ef1b3fc5d6b2e603a129d9cea00f1bc83cb8f1e67326ae5aaf00febf7b",
        "git_blob": "38c955f9521320a7438b65df5b6c88e30e1eedd7"
    },
    {
        "path": "compatibility/default-task-domain-vm-transition-abi.json",
        "bytes": 52033,
        "sha256": "f4909a1aed04cc1299ece7ac3b37547652369020825ab8e553679bfde345fd51",
        "git_blob": "37fa5ef4e89e298ac8ee686baea47519467c3c81"
    },
    {
        "path": "docs/native-default-task-domain-vm-transition-model.md",
        "bytes": 21951,
        "sha256": "b29d724ffc6e034368f24b9c772080819c6b8ffb93d367627831b1ce3b0134d2",
        "git_blob": "3db2e4e81cedae08362250b21466b89ae27abc8b"
    },
    {
        "path": "docs/native-default-task-domain-vm-transition.md",
        "bytes": 27776,
        "sha256": "2bab1a8f722bcb778d20ac7a4096986b50e4ce3b7b1e99679698fd7cf2031793",
        "git_blob": "3b14e320afbe93e549259e5f5e784e109b88cd01"
    },
    {
        "path": "src/default_task_domain_owner.hepta",
        "bytes": 70891,
        "sha256": "7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415",
        "git_blob": "2be541a08f529a919a0db95b7743e1fe5562e35b"
    },
    {
        "path": "src/default_task_domain_paging.hepta",
        "bytes": 26424,
        "sha256": "4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f",
        "git_blob": "0575901916937f1d00ed86f060ea5652095412a1"
    },
    {
        "path": "src/default_task_domain_vm_request.hepta",
        "bytes": 22688,
        "sha256": "a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614",
        "git_blob": "397ef75af14d994b75ef641499bcd2492f03a166"
    },
    {
        "path": "src/default_task_domain_vm_state.hepta",
        "bytes": 49800,
        "sha256": "13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e",
        "git_blob": "2a3526d838a3e1e5e4c602daa763f8ebef884934"
    },
    {
        "path": "src/default_task_domain_vm_transition.hepta",
        "bytes": 72681,
        "sha256": "ab913b9f3f524518de3795026aadd4fabcb5fc9cc7c5672c9d0937b257ad48a2",
        "git_blob": "4516f363b062652381aa84a145a64520d79624ad"
    },
    {
        "path": "src/disk_init_anon_map.hepta",
        "bytes": 70222,
        "sha256": "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a",
        "git_blob": "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
    },
    {
        "path": "src/disk_init_anon_shadow.hepta",
        "bytes": 48940,
        "sha256": "ac27706cba785171bcec24c4f8a2face853f54e29e4c5e014b9bdee8e4f5d9ba",
        "git_blob": "fe90088d02b1ae217f12d2c6ba182f16792a393f"
    },
    {
        "path": "src/pmm_multi_arena.hepta",
        "bytes": 64581,
        "sha256": "d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c",
        "git_blob": "05c6ff5f9a0b51c824bfe425713aac375992d8b6"
    },
    {
        "path": "tests/default_task_domain_owner_cases.py",
        "bytes": 30251,
        "sha256": "61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1",
        "git_blob": "0a0ddbaf0dd3380671fc014eec274d5c081d5af7"
    },
    {
        "path": "tests/default_task_domain_owner_oracle.py",
        "bytes": 14929,
        "sha256": "6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3",
        "git_blob": "1317755393f171f70a79cfa27a83c77d55811519"
    },
    {
        "path": "tests/default_task_domain_paging_cases.py",
        "bytes": 28345,
        "sha256": "507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4",
        "git_blob": "38708401cde571823ef87c051b166a352620d570"
    },
    {
        "path": "tests/default_task_domain_paging_oracle.py",
        "bytes": 8036,
        "sha256": "26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e",
        "git_blob": "285eabaf5859c436aba1370ce2d64166c0f5f5f6"
    },
    {
        "path": "tests/default_task_domain_vm_request_cases.py",
        "bytes": 43707,
        "sha256": "e03440a718b04023ad09508179d32eb1b3937794bb0a6f1267874a42ca8635c5",
        "git_blob": "14dbf211400e56c28d35e454bb27670df6bd0a01"
    },
    {
        "path": "tests/default_task_domain_vm_request_oracle.py",
        "bytes": 11908,
        "sha256": "d247de4af56c9fbbf1ccf49c1b339e24bc8cc39e11eedd7df28b4e664051e97e",
        "git_blob": "f58ab053a1ab8edd9a40c9a636e9d5590cb0a811"
    },
    {
        "path": "tests/default_task_domain_vm_state_cases.py",
        "bytes": 38877,
        "sha256": "af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a",
        "git_blob": "4af1199c59d21e742c9b6289de20a5835f13dfd7"
    },
    {
        "path": "tests/default_task_domain_vm_state_oracle.py",
        "bytes": 10722,
        "sha256": "194884de766bcd93fbe80bae60c6eb8a4315b9a5a6a6b5ab4e6d2de0924797f3",
        "git_blob": "82515378fdef4d7134c12b485738ba068f6d17e9"
    },
    {
        "path": "tests/default_task_domain_vm_transition_cases.py",
        "bytes": 44517,
        "sha256": "5e1406a9baebc3dcdb616c5e00fd29dd396197ebcf46f5c19f766552db97516b",
        "git_blob": "6aa6bcca49dd7e3a1fc4790efbd09b907f85e9bc"
    },
    {
        "path": "tests/default_task_domain_vm_transition_oracle.py",
        "bytes": 28189,
        "sha256": "e523f5c7a53becdee388a84acebadc9a4345a4dcc953fea7dba87dd06b1da486",
        "git_blob": "6e0e153378b52b52f64139a2cf1b25e7b6ed5345"
    },
    {
        "path": "tests/default_task_pool_pair_cases.py",
        "bytes": 37636,
        "sha256": "e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85",
        "git_blob": "0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e"
    },
    {
        "path": "tests/default_task_pool_pair_oracle.py",
        "bytes": 26379,
        "sha256": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
        "git_blob": "c96dc5e12b33124648e1a16e2d76aa9b3bc0481e"
    }
]
MODEL_PATHS = {pin["path"] for pin in EXPECTED_SOURCES if pin["path"].endswith(".py")}
MODEL_MODULES = {Path(path).stem for path in MODEL_PATHS}


def demand(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def write_bytes(path, raw, *, new=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb" if new else "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    demand(path.read_bytes() == raw, "complete write readback differs: " + str(path))


def write_json(path, value):
    raw = canonical(value)
    tmp = path.with_name(path.name + ".writing")
    write_bytes(tmp, raw)
    tmp.replace(path)
    demand(path.read_bytes() == raw, "complete JSON readback differs")


def append_event(stream, value):
    raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
    stream.write(raw)
    stream.flush()
    os.fsync(stream.fileno())


def failure_record(error):
    return {"type": type(error).__name__, "message": str(error),
            "traceback": traceback.format_exc()}


class Payloads:
    """Content-addressed complete buffers; only metadata is retained globally."""
    def __init__(self, output):
        self.root = output / "payloads"
        self.root.mkdir()
        self.rows = {}
        self.readonly = False

    @classmethod
    def from_saved(cls, output):
        result = cls.__new__(cls)
        result.root = output / "payloads"
        raw = (output / "payload-inventory.json").read_bytes()
        result.rows = json.loads(raw)
        demand(type(result.rows) is dict and canonical(result.rows) == raw,
               "payload inventory is not the exact canonical saved object")
        result.readonly = True
        return result

    def put(self, raw):
        demand(not self.readonly, "read-only payload store cannot write")
        demand(type(raw) is bytes and 0 < len(raw) <= EXPECTED_MAX_BYTES,
               "payload is not a bounded complete immutable root")
        key = hashlib.sha256(raw).hexdigest()
        if key not in self.rows:
            packed = zlib.compress(raw, 6)
            path = self.root / (key + ".zlib")
            write_bytes(path, packed, new=True)
            self.rows[key] = {
                "path": "payloads/" + path.name,
                "raw": identity(raw), "compressed": identity(packed),
            }
        demand(self.get(key) == raw, "complete payload encoding or duplicate-key bytes differ")
        return key

    def get(self, key):
        demand(type(key) is str and len(key) == 64
               and all(c in "0123456789abcdef" for c in key), "invalid payload key")
        row = self.rows[key]
        demand(set(row) == {"path", "raw", "compressed"}
               and row["path"] == "payloads/" + key + ".zlib", "payload path differs")
        size = row["raw"]["bytes"]
        demand(type(size) is int and 0 < size <= EXPECTED_MAX_BYTES
               and row["raw"]["sha256"] == key, "raw payload identity is invalid")
        packed = (self.root / (key + ".zlib")).read_bytes()
        demand(identity(packed) == row["compressed"], "compressed payload identity differs")
        decoder = zlib.decompressobj()
        body = decoder.decompress(packed, size + 1)
        demand(len(body) == size and decoder.eof
               and not decoder.unused_data and not decoder.unconsumed_tail,
               "compressed payload does not end at its complete declared root")
        demand(identity(body) == row["raw"], "complete decoded payload identity differs")
        return body

    def verify_all(self):
        demand({p.name for p in self.root.iterdir()} == {key + ".zlib" for key in self.rows},
               "complete compressed-file inventory differs")
        for key in self.rows:
            self.get(key)
        return {
            "unique_payloads": len(self.rows),
            "raw_bytes": sum(x["raw"]["bytes"] for x in self.rows.values()),
            "compressed_bytes": sum(x["compressed"]["bytes"] for x in self.rows.values()),
            "complete_payload_readback": True, "compressed_stream_eof_verified": True,
            "unexpected_or_missing_payload_files": 0,
        }


def bind_sources(root, pins, output):
    demand(pins == EXPECTED_SOURCES, "source pins differ from the fixed bc618 closure")
    demand(len(pins) == 27 and len(MODEL_PATHS) == len(MODEL_MODULES) == 12,
           "complete twelve-model and production/document closure required")
    originals, inventory = {}, []
    for pin in pins:
        relative = Path(pin["path"])
        demand(not relative.is_absolute() and ".." not in relative.parts, "invalid source path")
        path = root / relative
        raw = path.read_bytes()
        demand(identity(raw) == {k: pin[k] for k in ("bytes", "sha256", "git_blob")},
               "complete fixed source identity differs: " + pin["path"])
        imports = []
        if pin["path"] in MODEL_PATHS:
            parsed = ast.parse(raw, filename=pin["path"])
            for node in ast.walk(parsed):
                if isinstance(node, ast.Import):
                    imports.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    demand(node.level == 0, "relative model import not admitted")
                    imports.append(node.module)
            demand(set(imports) <= ALLOWED_STDLIB | MODEL_MODULES,
                   "non-model dependency imported: " + pin["path"])
        else:
            demand(path.suffix != ".py", "native/build reference script is not an audit input")
        write_bytes(output / "inputs" / relative, raw, new=True)
        originals[pin["path"]] = raw
        inventory.append({**pin, "imports": imports,
                          "importable_model": pin["path"] in MODEL_PATHS})
    return originals, inventory


def encoded(value):
    demand(type(value) is int and 0 <= value <= (1 << 64) - 1, "result is not full u64")
    return {"u64_decimal": str(value), "little_endian_hex": value.to_bytes(8, "little").hex()}


def decoded(value):
    demand(type(value) is dict and set(value) == {"u64_decimal", "little_endian_hex"},
           "u64 encoding shape differs")
    number = int(value["u64_decimal"])
    demand(encoded(number) == value, "u64 encoding is not complete and canonical")
    return number


def row_metadata(row):
    return {key: value for key, value in row.items() if key != "before"}


class Lifetimes:
    """Bound live bytes while permanently remembering issued identity descriptors."""
    def __init__(self, sizes):
        self.sizes = sizes
        self.live, self.births = {}, {}
        self.retired, self.names = set(), set()
        self.started_lifetimes, self.closed_lifetimes = set(), set()
        self.active_lifetime = None
        self.entries, self.categories, self.returns = Counter(), Counter(), Counter()
        self.calls = self.allocations = self.reuses = self.releases = self.arguments = 0
        self.max_roots = self.max_bytes = 0
        self.dormant_retirements = self.dormant_lifetimes = 0
        self.complete_argument_bytes = 0

    def snapshot(self, payloads, values=None):
        current = self.live if values is None else values
        return [{"root_id": key, "creation_ordinal": self.births[key],
                 "payload": payloads.put(body)} for key, body in current.items()]

    def check_snapshot(self, rows, payloads):
        demand(type(rows) is list and len(rows) == len(self.live), "live snapshot size differs")
        demand([row["root_id"] for row in rows] == list(self.live),
               "complete live snapshot identity/order differs")
        for row in rows:
            demand(set(row) == {"root_id", "creation_ordinal", "payload"},
                   "live snapshot fields differ")
            key = row["root_id"]
            demand(type(row["creation_ordinal"]) is int
                   and row["creation_ordinal"] == self.births[key],
                   "root creation ordinal changed")
            demand(payloads.get(row["payload"]) == self.live[key],
                   "complete retained or dormant payload differs")

    def before(self, row):
        fields = {"name", "entry", "category", "before", "lengths", "root_ids", "reused",
                  "lifetime", "release_after", "row_protocol"}
        demand(type(row) is dict and set(row) == fields and row["row_protocol"] == PROTOCOL,
               "case row protocol differs")
        demand(type(row["name"]) is str and row["name"] not in self.names, "case name reused")
        demand(row["entry"] in self.sizes and type(row["category"]) is str, "entry/category differs")
        demand(type(row["lifetime"]) is str and bool(row["lifetime"]), "invalid lifetime identity")
        if self.active_lifetime is None:
            demand(not self.live and row["lifetime"] not in self.started_lifetimes,
                   "closed lifetime identity reappeared")
            self.active_lifetime = row["lifetime"]
            self.started_lifetimes.add(row["lifetime"])
        demand(row["lifetime"] == self.active_lifetime, "lifetimes overlap")
        self.names.add(row["name"])
        ids, before, lengths = row["root_ids"], row["before"], row["lengths"]
        demand(all(type(part) is tuple for part in
                   (ids, before, lengths, row["reused"], row["release_after"])),
               "case tuple fields differ")
        demand(len(ids) == len(before) == len(lengths) == 3
               and all(type(key) is str and bool(key) for key in ids)
               and len(set(ids)) == 3, "three distinct root identities required")
        demand(all(key not in self.retired for key in ids), "retired root identity reappeared")
        reused = tuple(key for key in ids if key in self.live)
        demand(row["reused"] == reused, "declared reused-root inventory differs")
        for key, body, length, size in zip(ids, before, lengths, self.sizes[row["entry"]], strict=True):
            demand(type(body) is bytes and type(length) is int
                   and 0 <= length <= (1 << 64) - 1 and len(body) >= max(size, length),
                   "declared shape lacks complete ordinary backing data")
            if key in self.live:
                demand(self.live[key] == body, "complete prior after-root changed before reuse")
                self.reuses += 1
            else:
                demand(key not in self.births, "previously issued root identity reappeared")
                self.births[key] = self.allocations
                self.allocations += 1
                self.live[key] = body
        demand(len(self.live) <= EXPECTED_MAX_ROOTS
               and sum(map(len, self.live.values())) <= EXPECTED_MAX_BYTES,
               "designed live-root/payload bound exceeded")
        self.max_roots = max(self.max_roots, len(self.live))
        self.max_bytes = max(self.max_bytes, sum(map(len, self.live.values())))
        self.arguments += 3

    def after(self, row, code, after, info):
        before, ids = row["before"], row["root_ids"]
        encoded(code)
        demand(type(after) is tuple and len(after) == 3
               and all(type(body) is bytes for body in after), "after roots are not complete bytes")
        demand(after[:2] == before[:2], "read-only complete roots changed")
        demand(tuple(map(len, after)) == tuple(map(len, before)), "allocation extent changed")
        for prior, actual, size in zip(before, after, self.sizes[row["entry"]], strict=True):
            demand(actual[size:] == prior[size:], "complete allocation tail changed")
        if row["entry"] == "validate":
            demand(after[2][:524288] == before[2][:524288],
                   "complete supplied validation proposal changed")
        demand(type(info) is dict and info["model_only"] is True, "non-model result information")
        if row["lengths"] != self.sizes[row["entry"]]:
            demand(code == (-22 & ((1 << 64) - 1)) and after == before
                   and info["model_import_path"] == [], "shape refusal relation differs")
        for field in ("observed_import_calls", "commit_authorized", "stage_commit_authorized",
                      "actual_activation", "zero_obligations_are_completion",
                      "intermediate_publication_observed", "physical_page_ownership_qualified",
                      "whole_current_snapshot_is_atomic", "failed_private_effects_are_rollback"):
            demand(info[field] is False, "model unexpectedly claims authority: " + field)
        for field in ("actual_pmm_calls", "actual_physical_accesses", "actual_zeroing_operations",
                      "actual_publications", "actual_live_commits", "actual_syscall_completions",
                      "guest_executions"):
            demand(type(info[field]) is int and info[field] == 0,
                   "model info claims actual execution: " + field)
        demand(info["physical_addresses_are_data"] is True
               and info["full_linux_acceptance"] == "HOLD", "model scope differs")
        for key, body in zip(ids, after, strict=True):
            self.live[key] = body
        self.calls += 1
        self.entries[row["entry"]] += 1
        self.categories[row["category"]] += 1
        self.returns[str(code)] += 1
        self.complete_argument_bytes += sum(map(len, before)) + sum(map(len, after))

    def retire(self, row):
        releases = row["release_after"]
        demand(len(set(releases)) == len(releases)
               and all(type(key) is str and key in self.live for key in releases),
               "invalid retirement boundary")
        if releases:
            demand(set(releases) == set(self.live), "lifetime release leaves an active root")
            dormant = len(set(releases) - set(row["root_ids"]))
            self.dormant_retirements += dormant
            self.dormant_lifetimes += int(dormant != 0)
            for key in releases:
                del self.live[key]
                self.retired.add(key)
            self.releases += len(releases)
            demand(self.active_lifetime not in self.closed_lifetimes, "lifetime closed twice")
            self.closed_lifetimes.add(self.active_lifetime)
            self.active_lifetime = None

    def inventory(self):
        return {
            "calls": self.calls, "allocations": self.allocations, "reuses": self.reuses,
            "root_arguments": self.arguments, "releases": self.releases,
            "entries": dict(sorted(self.entries.items())),
            "categories": dict(sorted(self.categories.items())),
            "returns": dict(sorted(self.returns.items())),
            "started_lifetimes": len(self.started_lifetimes),
            "closed_lifetimes": len(self.closed_lifetimes),
            "retired_root_ids": len(self.retired), "issued_root_ids": len(self.births),
            "live_root_ids": len(self.live), "active_lifetime": self.active_lifetime,
            "max_live_roots": self.max_roots, "max_live_payload_bytes": self.max_bytes,
            "dormant_roots_retired": self.dormant_retirements,
            "lifetimes_with_dormant_retirements": self.dormant_lifetimes,
            "complete_argument_before_after_bytes": self.complete_argument_bytes,
            "creation_ordinals": {"first": 0 if self.births else None,
                                  "next": self.allocations,
                                  "strictly_monotonic_for_new_ids": True},
        }


def file_identity(path):
    size = path.stat().st_size
    sha256 = hashlib.sha256()
    git_blob = hashlib.sha1(b"blob " + str(size).encode() + b"\0")
    total = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            sha256.update(chunk)
            git_blob.update(chunk)
            total += len(chunk)
    demand(total == size == path.stat().st_size, "file size changed during full read")
    return {"bytes": total, "sha256": sha256.hexdigest(), "git_blob": git_blob.hexdigest()}


def verify_model_design(model, cases, design):
    pins = {row["path"]: row for row in EXPECTED_SOURCES}
    demand(model.SIZES == cases.SIZES == EXPECTED_SIZES, "transition root shapes differ")
    demand(model.SOURCE_CHECKPOINT == PRODUCTION_COMMIT, "transition package pin differs")
    bound = (
        (model.SOURCE_SHA256, "src/default_task_domain_vm_transition.hepta"),
        (model.ABI_SHA256, "compatibility/default-task-domain-vm-transition-abi.json"),
        (model.REQUEST_SOURCE_SHA256, "src/default_task_domain_vm_request.hepta"),
        (model.REQUEST_ABI_SHA256, "compatibility/default-task-domain-vm-request-abi.json"),
        (model.STATE_SOURCE_SHA256, "src/default_task_domain_vm_state.hepta"),
        (model.STATE_ABI_SHA256, "compatibility/default-task-domain-vm-state-abi.json"),
        (model.PMM_SOURCE_SHA256, "src/pmm_multi_arena.hepta"),
        (model.MAP_SOURCE_SHA256, "src/disk_init_anon_map.hepta"),
        (model.SHADOW_SOURCE_SHA256, "src/disk_init_anon_shadow.hepta"),
        (cases.ORACLE_SHA256, "tests/default_task_domain_vm_transition_oracle.py"),
    )
    demand(all(value == pins[path]["sha256"] for value, path in bound),
           "model production or oracle identity pin differs")
    predecessors = {
        path: {key: pins[path][key] for key in ("bytes", "sha256", "git_blob")}
        for path in MODEL_PATHS
        if not path.startswith("tests/default_task_domain_vm_transition_")
    }
    demand(model.MODEL_SOURCE_IDENTITIES == predecessors, "ten-model dependency identity map differs")
    demand(cases.DEFAULT_SEED.hex() == SEED_HEX, "authored seed differs")
    demand(cases.EXPECTED_CALLS == EXPECTED_CALLS
           and cases.EXPECTED_ENTRIES == EXPECTED_ENTRIES
           and cases.EXPECTED_REUSES == EXPECTED_REUSES
           and cases.EXPECTED_ALLOCATIONS == EXPECTED_ALLOCATIONS
           and cases.EXPECTED_ARGUMENTS == EXPECTED_ARGUMENTS
           and cases.EXPECTED_LIFETIMES == EXPECTED_LIFETIMES
           and len(cases.EXPECTED_CATEGORIES) == EXPECTED_CATEGORIES
           and cases.EXPECTED_RETURNS == EXPECTED_RETURNS, "literal designed inventory differs")
    wanted = {
        "schema": "heptakernel.default-task-domain-vm-transition-designed-cases.v1",
        "status": "DESIGNED_NOT_EXECUTED", "row_protocol": PROTOCOL, "seed_hex": SEED_HEX,
        "planned_subject_entries": EXPECTED_CALLS, "planned_by_entry": EXPECTED_ENTRIES,
        "planned_categories": cases.EXPECTED_CATEGORIES, "planned_return_counts": EXPECTED_RETURNS,
        "planned_root_arguments": EXPECTED_ARGUMENTS, "planned_root_reuses": EXPECTED_REUSES,
        "planned_distinct_allocations": EXPECTED_ALLOCATIONS, "planned_lifetimes": EXPECTED_LIFETIMES,
        "planned_max_live_roots": EXPECTED_MAX_ROOTS,
        "planned_max_live_payload_bytes": EXPECTED_MAX_BYTES,
        "planned_retired_nonargument_roots": EXPECTED_DORMANT_RETIREMENTS,
        "planned_lifetimes_with_nonargument_retirement": EXPECTED_DORMANT_LIFETIMES,
        "retained_case_rows": False, "all_declared_lengths_genuinely_backed": True,
        "complete_prior_bytes_required": True, "retired_ids_never_reused": True,
        "release_after_requires_complete_dormant_readback": True,
        "lifetime_release_is_hia_resource_reclamation": False,
        "pending_zero_is_completion": False, "proposal_is_publication_authority": False,
        "stage_is_commit_authorization": False, "actual_native_subject_entries": 0,
        "actual_compiler_executions": 0, "actual_guest_executions": 0,
    }
    demand(all(design.get(key) == value for key, value in wanted.items()), "case design differs")
    demand(sum(cases.EXPECTED_CATEGORIES.values()) == EXPECTED_CALLS, "category sum differs")


def verify_inventory(tracker, category_counts):
    observed = tracker.inventory()
    demand(observed["calls"] == EXPECTED_CALLS
           and observed["entries"] == EXPECTED_ENTRIES
           and observed["categories"] == category_counts
           and observed["returns"] == EXPECTED_RETURNS, "complete result inventory differs")
    demand(observed["allocations"] == observed["releases"] == observed["retired_root_ids"]
           == observed["issued_root_ids"] == EXPECTED_ALLOCATIONS
           and observed["reuses"] == EXPECTED_REUSES
           and observed["root_arguments"] == EXPECTED_ARGUMENTS, "root inventory differs")
    demand(observed["started_lifetimes"] == observed["closed_lifetimes"] == EXPECTED_LIFETIMES
           and tracker.started_lifetimes == tracker.closed_lifetimes
           and not tracker.live and tracker.active_lifetime is None, "lifetime inventory differs")
    demand(observed["max_live_roots"] == EXPECTED_MAX_ROOTS
           and observed["max_live_payload_bytes"] == EXPECTED_MAX_BYTES,
           "exact maximum live inventory differs")
    demand(observed["dormant_roots_retired"] == EXPECTED_DORMANT_RETIREMENTS
           and observed["lifetimes_with_dormant_retirements"] == EXPECTED_DORMANT_LIFETIMES,
           "dormant retirement inventory differs")
    demand(list(tracker.births.values()) == list(range(EXPECTED_ALLOCATIONS))
           and set(tracker.births) == tracker.retired
           and len(tracker.names) == EXPECTED_CALLS, "monotonic identity inventory differs")
    return observed


def parse_event(raw):
    demand(raw.endswith(b"\n"), "partial journal line")
    value = json.loads(raw)
    demand((json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode() == raw,
           "journal event is not the exact canonical JSON")
    return value


def replay(journal_path, payloads, category_counts, expected):
    """Reconstruct only saved data; never call a model or iterate CaseStream."""
    tracker = Lifetimes(EXPECTED_SIZES)
    events = 0
    with journal_path.open("rb") as stream:
        while raw := stream.readline():
            demand(tracker.calls < EXPECTED_CALLS, "journal has extra rows")
            before_event = parse_event(raw)
            following = stream.readline()
            demand(bool(following), "journal ended between before and after")
            after_event = parse_event(following)
            demand(set(before_event) == {"stage", "index", "row", "payloads", "live_before"}
                   and set(after_event) == {"stage", "index", "result_u64", "model_info",
                                           "payloads", "live_after_before_release",
                                           "retiring_nonargument_roots"},
                   "journal event fields differ")
            demand(before_event["stage"] == "before"
                   and after_event["stage"] == "observed_before_assertions"
                   and before_event["index"] == after_event["index"] == tracker.calls,
                   "journal row order differs")
            tracker.check_snapshot(before_event["live_before"], payloads)
            row = dict(before_event["row"])
            demand("before" not in row, "metadata unexpectedly embeds a root")
            row["before"] = tuple(payloads.get(key) for key in before_event["payloads"])
            for field in ("lengths", "root_ids", "reused", "release_after"):
                demand(type(row[field]) is list, "saved tuple field differs")
                row[field] = tuple(row[field])
            tracker.before(row)
            after = tuple(payloads.get(key) for key in after_event["payloads"])
            tracker.after(row, decoded(after_event["result_u64"]), after,
                          after_event["model_info"])
            tracker.check_snapshot(after_event["live_after_before_release"], payloads)
            dormant = [key for key in row["release_after"] if key not in row["root_ids"]]
            demand(after_event["retiring_nonargument_roots"] == dormant,
                   "dormant retirement list differs")
            tracker.retire(row)
            events += 2
        demand(stream.read(1) == b"", "journal has unread trailing bytes")
    observed = verify_inventory(tracker, category_counts)
    demand(observed == expected and events == 2 * EXPECTED_CALLS,
           "complete saved replay differs from original audit")
    return {
        "status": "PASS", "journal_events": events, "complete_eof": True,
        "additional_model_predictions": 0, "additional_case_stream_iterations": 0,
        "complete_before_after_payloads": True, "complete_dormant_payload_readback": True,
        "scope": "saved ordinary model data only", "observed": observed,
    }


def reread_sources(root, output, originals, own_raw, pin_raw, pins_path):
    for name, raw in originals.items():
        demand((root / name).read_bytes() == raw
               and (output / "inputs" / name).read_bytes() == raw,
               "complete source readback changed: " + name)
    demand(Path(__file__).read_bytes() == own_raw
           and (output / "inputs/auditor.py").read_bytes() == own_raw,
           "auditor source changed")
    demand((output / "inputs/source-pins.json").read_bytes() == pin_raw,
           "saved pins changed")
    demand(pins_path.read_bytes() == pin_raw, "supplied pins changed")


def artifact_manifest(output):
    excluded = {output / "report.json", output / "artifact-manifest.json"}
    rows = []
    for path in sorted(output.rglob("*")):
        demand(not path.is_symlink(), "artifact symlink is not admitted")
        if path.is_file() and path not in excluded:
            rows.append({"path": str(path.relative_to(output)),
                         "mode": format(path.stat().st_mode & 0o777, "04o"),
                         **file_identity(path)})
    return rows


def run(args):
    demand(sys.flags.isolated == sys.flags.no_site == sys.flags.dont_write_bytecode == 1,
           "invoke with -I -S -B")
    demand(not sys.flags.optimize and __debug__, "unoptimized Python required")
    root, output, pins_path = args.root.resolve(), args.output.resolve(), args.pins.resolve()
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    report = {
        "schema": SCHEMA, "status": "FAIL", "phase": "source-binding",
        "model_source_commit": MODEL_COMMIT, "production_source_commit": PRODUCTION_COMMIT,
        "baseline_auditor_commit": BASELINE_COMMIT,
        "baseline_auditor_sha256": BASELINE_AUDITOR_SHA256,
        "output": str(output), "checkout": str(root),
        "started_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "case_stream_traversals": 0, "case_stream_next_attempts": 0,
        "case_stream_exhausted": False, "yielded_rows": 0,
        "explicit_prediction_attempts": 0, "completed_explicit_predictions": 0,
        "completed_rows": 0, "complete_source_readback": False,
        "scope": dict(SCOPE),
    }
    write_json(output / "report.json", report)
    payloads, tracker = None, None
    try:
        payloads = Payloads(output)
        pin_raw = pins_path.read_bytes()
        pins = json.loads(pin_raw)
        write_bytes(output / "inputs/source-pins.json", pin_raw, new=True)
        originals, inventory = bind_sources(root, pins, output)
        own_raw = Path(__file__).read_bytes()
        write_bytes(output / "inputs/auditor.py", own_raw, new=True)
        report["auditor"] = identity(own_raw)
        report["source_pins"] = identity(pin_raw)
        report["source_inputs"] = inventory
        report["python"] = {
            "path": str(Path(sys.executable).resolve()),
            **file_identity(Path(sys.executable).resolve()), "version": sys.version,
            "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
            "dont_write_bytecode": sys.flags.dont_write_bytecode,
            "optimize": sys.flags.optimize,
        }
        sys.path.insert(0, str(root / "tests"))
        model = importlib.import_module("default_task_domain_vm_transition_oracle")
        cases = importlib.import_module("default_task_domain_vm_transition_cases")
        imported = {name for name in sys.modules if name.startswith("default_task_")}
        demand(imported == MODEL_MODULES, "complete imported twelve-model closure differs")
        for name in imported:
            demand(Path(sys.modules[name].__file__).resolve() == root / "tests" / (name + ".py"),
                   "model import resolved outside exact source directory")
        report["imported_model_modules"] = sorted(imported)
        seed = bytes.fromhex(SEED_HEX)
        write_bytes(output / "seed.bin", seed, new=True)
        report["seed"] = identity(seed)
        rows, design = cases.campaign(seed)
        demand(type(rows) is cases.CaseStream and len(rows) == EXPECTED_CALLS,
               "original complete CaseStream required")
        verify_model_design(model, cases, design)
        write_json(output / "authored-design.json", design)
        report["authored_design"] = file_identity(output / "authored-design.json")
        tracker = Lifetimes(EXPECTED_SIZES)
        iterator = iter(rows)
        report.update(phase="before-case-stream-next", case_stream_traversals=1)
        write_json(output / "report.json", report)
        with (output / "journal.jsonl").open("xb") as journal:
            while True:
                report.update(phase="before-case-stream-next",
                              next_index=report["yielded_rows"])
                report["case_stream_next_attempts"] += 1
                write_json(output / "report.json", report)
                try:
                    row = next(iterator)
                except StopIteration:
                    report["case_stream_exhausted"] = True
                    break
                index = report["yielded_rows"]
                report["yielded_rows"] += 1
                demand(index < EXPECTED_CALLS, "CaseStream yielded an extra row")
                report.update(phase="saving-complete-before",
                              last_index=index, last_name=row["name"])
                write_json(output / "report.json", report)
                before_keys = [payloads.put(body) for body in row["before"]]
                live_before = tracker.snapshot(payloads)
                append_event(journal, {
                    "stage": "before", "index": index, "row": row_metadata(row),
                    "payloads": before_keys, "live_before": live_before,
                })
                tracker.check_snapshot(live_before, payloads)
                tracker.before(row)
                report["explicit_prediction_attempts"] += 1
                report["phase"] = "before-explicit-predict"
                write_json(output / "report.json", report)
                code, after, info = model.predict(row["entry"], row["before"], row["lengths"])
                report["completed_explicit_predictions"] += 1
                report["phase"] = "returned-before-relation-assertions"
                write_json(output / "report.json", report)
                after_keys = [payloads.put(body) for body in after]
                following_live = dict(tracker.live)
                following_live.update(zip(row["root_ids"], after, strict=True))
                live_after = tracker.snapshot(payloads, following_live)
                dormant = [key for key in row["release_after"] if key not in row["root_ids"]]
                append_event(journal, {
                    "stage": "observed_before_assertions", "index": index,
                    "result_u64": encoded(code), "model_info": info, "payloads": after_keys,
                    "live_after_before_release": live_after,
                    "retiring_nonargument_roots": dormant,
                })
                # Complete returned bytes and every dormant root are durable before
                # relation assertions or removal of any live identity.
                tracker.after(row, code, after, info)
                tracker.check_snapshot(live_after, payloads)
                tracker.retire(row)
                report["completed_rows"] += 1
                report["phase"] = "row-complete"
                write_json(output / "report.json", report)
                if report["completed_rows"] % 500 == 0:
                    print(json.dumps({"completed_rows": report["completed_rows"],
                                      "scope": "pure-model-only"}), flush=True)
                del following_live, after, info, row
        observed = verify_inventory(tracker, cases.EXPECTED_CATEGORIES)
        demand(report["yielded_rows"] == report["completed_rows"]
               == report["explicit_prediction_attempts"]
               == report["completed_explicit_predictions"] == EXPECTED_CALLS,
               "complete explicit prediction inventory differs")
        demand(report["case_stream_next_attempts"] == EXPECTED_CALLS + 1
               and report["case_stream_exhausted"] is True
               and report["case_stream_traversals"] == 1, "CaseStream EOF/traversal differs")
        report["observed"] = observed
        root_identities = [
            {"root_id": key, "creation_ordinal": ordinal, "retired": key in tracker.retired}
            for key, ordinal in tracker.births.items()
        ]
        lifetime_identities = {
            "started": sorted(tracker.started_lifetimes),
            "closed": sorted(tracker.closed_lifetimes), "active": tracker.active_lifetime,
        }
        write_json(output / "root-identities.json", root_identities)
        write_json(output / "lifetime-identities.json", lifetime_identities)
        report["root_identities"] = file_identity(output / "root-identities.json")
        report["lifetime_identities"] = file_identity(output / "lifetime-identities.json")
        report["phase"] = "complete-payload-and-journal-readback"
        write_json(output / "report.json", report)
        write_json(output / "payload-inventory.json", payloads.rows)
        report["payload_inventory"] = file_identity(output / "payload-inventory.json")
        report["payload_readback"] = payloads.verify_all()
        saved_payloads = Payloads.from_saved(output)
        demand(saved_payloads.rows == payloads.rows, "reread payload inventory differs")
        demand(saved_payloads.verify_all() == report["payload_readback"],
               "full compressed and decoded inventory readback differs")
        journal_identity = file_identity(output / "journal.jsonl")
        report["journal"] = journal_identity
        # No model reference is passed to replay; it has no generation/prediction call.
        report["journal_replay"] = replay(output / "journal.jsonl", saved_payloads,
                                          cases.EXPECTED_CATEGORIES, observed)
        demand(file_identity(output / "journal.jsonl") == journal_identity,
               "journal changed during complete EOF replay")
        demand(json.loads((output / "root-identities.json").read_bytes()) == root_identities
               and json.loads((output / "lifetime-identities.json").read_bytes())
               == lifetime_identities, "complete identity descriptor readback differs")
        reread_sources(root, output, originals, own_raw, pin_raw, pins_path)
        demand((output / "seed.bin").read_bytes() == seed, "saved seed changed")
        report["complete_source_readback"] = True
        report["phase"] = "complete-artifact-inventory"
        write_json(output / "report.json", report)
        manifest = artifact_manifest(output)
        write_json(output / "artifact-manifest.json", manifest)
        demand(json.loads((output / "artifact-manifest.json").read_bytes()) == manifest
               and artifact_manifest(output) == manifest, "complete artifact inventory differs")
        report["artifact_manifest"] = {
            "path": "artifact-manifest.json",
            **file_identity(output / "artifact-manifest.json"),
            "files": len(manifest), "payload_bytes": sum(row["bytes"] for row in manifest),
            "excluded_self_referential_paths": ["artifact-manifest.json", "report.json"],
        }
        report.update(
            status="MODEL_ONLY_PASS", phase="complete",
            elapsed_seconds=time.monotonic() - started,
            peak_rss={"value": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      "units": "KiB" if sys.platform.startswith("linux") else "platform-specific"},
            completed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        )
        write_json(output / "report.json", report)
        demand((output / "report.json").read_bytes() == canonical(report),
               "complete final report readback differs")
    except BaseException as error:
        failed_phase = report["phase"]
        report.update(
            status="FAIL", phase="failed", failed_phase=failed_phase,
            failure=failure_record(error), elapsed_seconds=time.monotonic() - started,
            peak_rss={"value": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                      "units": "KiB" if sys.platform.startswith("linux") else "platform-specific"},
            failed_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        )
        if tracker is not None:
            report["observed_partial"] = tracker.inventory()
        try:
            if payloads is not None:
                write_json(output / "payload-inventory.json", payloads.rows)
            partial = artifact_manifest(output)
            write_json(output / "artifact-manifest.json", partial)
            report["partial_artifact_manifest"] = {
                "path": "artifact-manifest.json",
                **file_identity(output / "artifact-manifest.json"), "files": len(partial),
                "complete_campaign": False,
            }
        except BaseException as preserved:
            report["preservation_failure"] = failure_record(preserved)
        write_json(output / "report.json", report)
        raise
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--pins", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    report = run(parser.parse_args())
    print(json.dumps({
        "schema": report["schema"], "status": report["status"], "observed": report["observed"],
        "explicit_prediction_attempts": report["explicit_prediction_attempts"],
        "completed_explicit_predictions": report["completed_explicit_predictions"],
        "case_stream_traversals": report["case_stream_traversals"],
        "case_stream_next_attempts": report["case_stream_next_attempts"],
        "payload_readback": report["payload_readback"],
        "journal_events": report["journal_replay"]["journal_events"], "scope": report["scope"],
    }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
