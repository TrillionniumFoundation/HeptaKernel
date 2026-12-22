#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte model of the initial dual workspace tables.

All physical-looking values remain serialized integers. This module does not
interpret HIA, load native objects, install tables, authenticate a task or boot,
grant a lease, retire aliases, or zero physical pages. Predictions describe the
normal allocated-buffer contract and its complete private scratch effects.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import default_task_domain_paging_oracle as paging_model
import directory_workspace327_memory_reference as ram_model

MODEL_SCHEMA = "heptakernel.directory-workspace327-mapping-model.v1"
SOURCE_CHECKPOINT = "3cf4f7b70edb5d968dd970d9d96b7818fbca0718"
QUALIFICATION = "SOURCE_ONLY_NOT_EXECUTED"
NATIVE_OBJECT_PINS = {
    "caller": "PENDING", "workspace_ram": "PENDING", "initial_paging": "PENDING",
    "domain_owner": "PENDING", "boot_native_e820": "PENDING",
    "boot_native_reservation": "PENDING",
}
MASK = (1 << 64) - 1
PAGE = 4096
NX = 1 << 63
INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES = 221696, 271104, 24576
CONFIG_BYTES, CONTEXT_PREFIX_BYTES, INITIAL_IMAGE_BYTES = 64, 65600, 24704
TABLE_BYTES, TABLE_WORDS = 24576, 3072
HEADER_BYTES, SNAPSHOT_AT = 256, 256
TABLE_OFFSETS = (221952, 246528)
CONFIG_OFFSETS = (40960, 131328)
CONTEXT_OFFSETS = (41024, 131392)
IMAGE_OFFSETS = (106624, 196992)
BOOT_BYTES, RAM_RECORD_AT = 16384, 16384
RESOURCE_BYTES = (24704, 8192, 4096, 122880)
PAYLOAD_BASE, PAYLOAD_END = 0x620000, 0x767000
GUARD_BASE, GUARD_END = 0x61F000, 0x768000
LEAF_FLAGS = NX | 3
MAGIC = 3553400794743327560
SIZES = {name: (INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES)
         for name in ("prepare", "check")}
EXPORTS = {
    "prepare": "native_directory_workspace327_mapping_prepare",
    "check": "native_directory_workspace327_mapping_check",
}
MUTABLE_INDICES = {"prepare": (1, 2), "check": (2,)}
ERR_INVALID, ERR_IO, ERR_STALE = -22, -5, -11
INPUT_REGIONS = (
    ("boot", 0, 16384), ("ram_record", 16384, 24576),
    ("config0", 40960, 64), ("context0", 41024, 65600),
    ("image0", 106624, 24704), ("config1", 131328, 64),
    ("context1", 131392, 65600), ("image1", 196992, 24704),
)
RECORD_REGIONS = (
    ("header", 0, HEADER_BYTES), ("snapshot", SNAPSHOT_AT, INPUT_BYTES),
    ("table0", TABLE_OFFSETS[0], TABLE_BYTES),
    ("table1", TABLE_OFFSETS[1], TABLE_BYTES),
)

# The fixed original models are called as pure Python byte relations. This is
# model composition, never an observation of a native provider invocation.
SOURCE_IDENTITIES = {
    "src/default_task_workspace_mapping.hepta": {
        "bytes": 28913,
        "sha256": "26f81c9e464e4739b05dd2f599c7661cd70247e55a2f865e6fde39bee3e4b476",
        "git_blob_sha1": "fd5d4bb9abd5ccb248ef6234b72709ed4fbb819b"
    },
    "compatibility/default-task-workspace-mapping-abi.json": {
        "bytes": 44219,
        "sha256": "3fb3598a80648fdce88519ae29df0ae470145096f31c3fc9641d991cd3b1045f",
        "git_blob_sha1": "bd941a21d4e0f199534832d107bea08aaf756c91"
    },
    "docs/native-default-task-workspace-mapping.md": {
        "bytes": 21068,
        "sha256": "56ee80c8fb10fd6fa5e623c160737e20a9ae2ac1e608c558c1a32714b1c9bd3c",
        "git_blob_sha1": "0f72edd91513f94162155a557cd5a0a68d0f69da"
    },
    "src/default_task_workspace_memory.hepta": {
        "bytes": 38130,
        "sha256": "5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b",
        "git_blob_sha1": "364a969234f02b7b1ad8afad8406e64f5214bc42"
    },
    "compatibility/default-task-workspace-memory-abi.json": {
        "bytes": 34135,
        "sha256": "0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c",
        "git_blob_sha1": "d56fd8c6da2b236e30579f3b388eea2b22479341"
    },
    "src/default_task_domain_paging.hepta": {
        "bytes": 26424,
        "sha256": "4b3ba831adf97762c888634013d50a544350a763bb68fa4d10bc27fdadb5018f",
        "git_blob_sha1": "0575901916937f1d00ed86f060ea5652095412a1"
    },
    "compatibility/default-task-domain-paging-abi.json": {
        "bytes": 25625,
        "sha256": "1da30dc4ff90908262368bed2d2eea9a380f253dcde62f0376c52474112c7854",
        "git_blob_sha1": "a9259a2e9dc7020c66acae3e3c9b7afe0255b3ba"
    },
    "src/default_task_domain_owner.hepta": {
        "bytes": 70891,
        "sha256": "7121037875a7b47c404ffe57af41a2dbcea64f8a76039646035ca8804cb01415",
        "git_blob_sha1": "2be541a08f529a919a0db95b7743e1fe5562e35b"
    },
    "compatibility/default-task-domain-owner-abi.json": {
        "bytes": 25018,
        "sha256": "cdc3fab84cb8bf0ff27f1d9eea3b0fe7fa2b0c9ceec8098651b66f0780680971",
        "git_blob_sha1": "038cd035899e3e296e612896e000aaf56e98b92c"
    },
    "src/e820_region.hepta": {
        "bytes": 19661,
        "sha256": "1195866579b208a81c3387d8cf3e1a177c84c442b8c21994cfe9059ebfbe3b6b",
        "git_blob_sha1": "0a60062c6dd84c587050fcc25dd8d7bdd3cb7d6d"
    },
    "src/reservation_gate.hepta": {
        "bytes": 11097,
        "sha256": "f5ef329e52660ec465e8e59e21063a128558edab971bc2f4f327043700d1def4",
        "git_blob_sha1": "84f4833031b59f1ac41fdf09042daf6e4697d17f"
    }
}
MODEL_SOURCE_IDENTITIES = {
    "tests/default_task_pool_pair_oracle.py": {
        "bytes": 26379,
        "sha256": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
        "git_blob_sha1": "c96dc5e12b33124648e1a16e2d76aa9b3bc0481e"
    },
    "tests/default_task_pool_pair_cases.py": {
        "bytes": 37636,
        "sha256": "e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85",
        "git_blob_sha1": "0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e"
    },
    "tests/default_task_domain_owner_oracle.py": {
        "bytes": 14929,
        "sha256": "6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3",
        "git_blob_sha1": "1317755393f171f70a79cfa27a83c77d55811519"
    },
    "tests/default_task_domain_owner_cases.py": {
        "bytes": 30251,
        "sha256": "61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1",
        "git_blob_sha1": "0a0ddbaf0dd3380671fc014eec274d5c081d5af7"
    },
    "tests/default_task_domain_paging_oracle.py": {
        "bytes": 8036,
        "sha256": "26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e",
        "git_blob_sha1": "285eabaf5859c436aba1370ce2d64166c0f5f5f6"
    },
    "tests/default_task_domain_paging_cases.py": {
        "bytes": 28345,
        "sha256": "507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4",
        "git_blob_sha1": "38708401cde571823ef87c051b166a352620d570"
    },
    "tests/default_task_workspace_memory_oracle.py": {
        "bytes": 15038,
        "sha256": "880ade1b980ccc2b422f54e769c07a3bfd7993065bebe54b15a44e00694c335b",
        "git_blob_sha1": "91f580fa9b423ffc2349ebb2d9d41ad09d103831"
    },
    "tests/default_task_workspace_memory_cases.py": {
        "bytes": 36453,
        "sha256": "2bfee58abad49696985a53a869849a55daa399e32222c897f9d1c7a0524e49d2",
        "git_blob_sha1": "f1cc13841ae78b4e6bfb564e22ce8bd10c05be47"
    }
}
MODEL_DOCUMENT_IDENTITIES = {
    "docs/native-default-task-pool-pair-model.md": {
        "bytes": 11921,
        "sha256": "b53ce5d03e3842fe069ca0a8b73f21ddae8e9fbdcab6695f09401ee090a5a6bb",
        "git_blob_sha1": "4ea93472095a66b740f46bc0ca452ecb785ef01a"
    },
    "docs/native-default-task-domain-owner-model.md": {
        "bytes": 9708,
        "sha256": "da183e732368eb3b6747e6d7885d46be8cd29df9957e64091d5837ac57ae6e02",
        "git_blob_sha1": "dea4cfbe4b8317ee1f9244863847e1c57e00655b"
    },
    "docs/native-default-task-domain-paging-model.md": {
        "bytes": 12128,
        "sha256": "7146bbc47c483c0aec6407028e973aacd831daf982fa9f3b5f988e0eef4fd754",
        "git_blob_sha1": "b0b062bcd8635de7d5495f6a4e4d052c5b10e3e7"
    },
    "docs/native-default-task-workspace-memory-model.md": {
        "bytes": 12673,
        "sha256": "b86686717f9303c3765840588f0d52526e7f2114f3a33c3ddfbe2cbc47a8cf73",
        "git_blob_sha1": "4495992f249d54ee14fbaeda6a2d74a23359676a"
    }
}

u64, put64, words = paging_model.u64, paging_model.put64, paging_model.words
pattern, changed, toggled = ram_model.pattern, ram_model.changed, ram_model.toggled


def source_identities():
    """Return the exact transitive source/model closure required by consumers."""
    result = {}
    for group in (ram_model.SOURCE_IDENTITIES, SOURCE_IDENTITIES,
                  MODEL_SOURCE_IDENTITIES, MODEL_DOCUMENT_IDENTITIES):
        for path, expected in group.items():
            assert path not in result or result[path] == expected, path
            result[path] = dict(expected)
    return result


def verify_source_files(repository_root):
    """Explicit full-byte readback; no import-time source reads or execution."""
    root = Path(repository_root)
    observed = {}
    for relative, expected in sorted(source_identities().items()):
        raw = (root / relative).read_bytes()
        actual = {
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha1": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
            ).hexdigest(),
        }
        assert actual == expected, (relative, actual, expected)
        observed[relative] = actual
    return observed


def _wire(value):
    """Keep complete u64 model details exact when future JSON readers use doubles."""
    if type(value) is int and not -(1 << 53) < value < (1 << 53):
        return str(value)
    if isinstance(value, dict):
        return {key: _wire(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_wire(item) for item in value]
    return value


def _task_roots(packet, task):
    config = packet[CONFIG_OFFSETS[task]:CONFIG_OFFSETS[task] + CONFIG_BYTES]
    context = packet[CONTEXT_OFFSETS[task]:CONTEXT_OFFSETS[task] + CONTEXT_PREFIX_BYTES]
    image = packet[IMAGE_OFFSETS[task]:IMAGE_OFFSETS[task] + INITIAL_IMAGE_BYTES]
    return config, context, image


def _pair_valid(packet):
    """Independent interval-product relation after both original admissions."""
    configs = tuple(_task_roots(packet, task)[0] for task in range(2))
    if tuple(u64(config, 56) for config in configs) != (0, 1):
        return False
    if u64(configs[0], 16) != u64(configs[1], 16):
        return False
    spans = tuple(tuple((u64(config, 24 + 8 * role),
                         u64(config, 24 + 8 * role) + extent)
                        for role, extent in enumerate(RESOURCE_BYTES))
                  for config in configs)
    # Original config admission already checked no wrap, bounds, alignment
    # and all six pairs within each task, including the full context tail.
    return all(left_end <= right_start or right_end <= left_start
               for left_start, left_end in spans[0]
               for right_start, right_end in spans[1])


def canonical_header(packet):
    """All 32 complete header words, including every reserved/effect zero."""
    assert len(packet) == INPUT_BYTES
    values = (
        MAGIC, 1, RECORD_BYTES, INPUT_BYTES, 2, 6, TABLE_WORDS, 327,
        PAYLOAD_BASE, PAYLOAD_END, GUARD_BASE, GUARD_END, LEAF_FLAGS,
        SNAPSHOT_AT, TABLE_OFFSETS[0], TABLE_OFFSETS[1],
        u64(packet, CONFIG_OFFSETS[0] + 24),
        u64(packet, CONFIG_OFFSETS[1] + 24),
        u64(packet, CONFIG_OFFSETS[0] + 16),
        INITIAL_IMAGE_BYTES, 128, RAMWORK_BYTES, 32, 359,
        0, 0, 0, 0, 0, 0, 0, 0,
    )
    assert len(values) == 32
    return words(*values)


def canonical_tables(packet):
    """Start from each entire original body and replace virtual leaf mappings.

    This encodes the hierarchy/virtual-address relation independently of the
    HIA flat-index branch. The six-table body is never truncated to the 327
    changes. Its existing parent addresses still refer to config[24].
    """
    result = []
    for task in range(2):
        _, _, initial = _task_roots(packet, task)
        table = bytearray(initial[:TABLE_BYTES])
        for virtual in range(PAYLOAD_BASE, PAYLOAD_END, PAGE):
            low_pt_index = (virtual >> 12) & 511
            put64(table, 3 * PAGE + low_pt_index * 8, virtual | LEAF_FLAGS)
        assert len(table) == TABLE_BYTES
        result.append(bytes(table))
    return tuple(result)


def canonical_record(packet):
    """Only expected ordinary bytes; no admission, publication or authority."""
    packet = bytes(packet)
    assert len(packet) == INPUT_BYTES
    first, second = canonical_tables(packet)
    result = canonical_header(packet) + packet + first + second
    assert len(result) == RECORD_BYTES
    return result


def _import_result(info, role, name, status, detail):
    info["model_import_path"].append(name)
    info["provider_results"].append({
        "role": role, "name": name,
        "return_u64_decimal": str(status),
        "return_u64_le_hex": words(status).hex(),
        "model_stage": detail["stage"],
        "nested_model": _wire(detail),
        "observed_import": False,
    })


def predict(entry, roots, lengths=None):
    """Full-u64 return, complete allocated roots and explicitly modeled effects."""
    if entry not in SIZES:
        raise ValueError("unknown workspace-mapping entry")
    before = tuple(bytes(root) for root in roots)
    sizes = SIZES[entry]
    declared = tuple(sizes if lengths is None else lengths)
    if (len(before) != 3 or len(declared) != 3
            or any(type(length) is not int or not 0 <= length <= len(root)
                   or len(root) < size
                   for root, length, size in zip(before, declared, sizes, strict=True))):
        raise ValueError("all views require complete ordinary allocations")
    after = list(before)
    info = {
        "schema": MODEL_SCHEMA, "entry": entry, "stage": "shape",
        "model_import_path": [], "provider_results": [],
        "modeled_direct_provider_calls": 0, "observed_import_calls": False,
        "paging0_admitted": False, "paging1_admitted": False,
        "pair_numeric_admitted": False, "ram_record_admitted": False,
        "record_cleared": False, "complete_input_snapshot_copied": False,
        "private_table_bodies_written": 0, "record_header_written": False,
        "model_record_prepared": False, "model_record_validated": False,
        "complete_header_compared": False, "complete_snapshot_compared": False,
        "model_table_word_comparisons": [0, 0],
        "ramwork_recomputed": False, "ramwork_changed": False,
        "model_only": True, "physical_addresses_are_data": True,
        "intermediate_publication_observed": False,
        "actual_boot_authenticated": False, "actual_task_authenticated": False,
        "actual_physical_ownership": False, "actual_mapping_activated": False,
        "actual_guard_page_installed": False, "actual_workspace_lease": False,
        "actual_zero_completed": False, "actual_loader_alias_retired": False,
        "actual_commit": False, "actual_syscall_completed": False,
        "actual_native_entries": 0, "actual_provider_entries": 0,
        "actual_privileged_entries": 0, "actual_guest_executions": 0,
        "new_fault_or_protected_memory_probes": 0,
        "modified_machine_code_executions": 0,
    }

    def finish(code, stage):
        code &= MASK
        info["stage"] = stage
        info["modeled_direct_provider_calls"] = len(info["model_import_path"])
        info["ramwork_changed"] = after[2] != before[2]
        info["record_changed"] = after[1] != before[1]
        info["readonly_roots_unchanged"] = all(
            after[index] == before[index]
            for index in range(3) if index not in MUTABLE_INDICES[entry]
        )
        info["all_allocation_tails_unchanged"] = all(
            after[index][size:] == before[index][size:]
            for index, size in enumerate(sizes)
        )
        assert info["readonly_roots_unchanged"]
        assert info["all_allocation_tails_unchanged"]
        if code and entry == "prepare":
            assert after[1] == before[1]
        return code, tuple(after), info

    if declared != sizes:
        return finish(ERR_INVALID, "shape")
    packet = before[0][:INPUT_BYTES]
    for task in range(2):
        original = _task_roots(packet, task)
        status, returned, detail = paging_model.predict("check", original)
        assert returned == original
        _import_result(info, "paging" + str(task),
                       "native_default_task_domain_paging_check", status, detail)
        if status:
            return finish(status, "paging" + str(task) + "-refusal")
        info["paging" + str(task) + "_admitted"] = True
    if not _pair_valid(packet):
        return finish(ERR_INVALID, "pair-refusal")
    info["pair_numeric_admitted"] = True
    ram_roots = (packet[:BOOT_BYTES],
                 packet[RAM_RECORD_AT:RAM_RECORD_AT + RAMWORK_BYTES], before[2])
    status, returned, detail = ram_model.predict("check", ram_roots)
    assert returned[0] == ram_roots[0] and returned[1] == ram_roots[1]
    after[2] = returned[2]
    _import_result(info, "ram", "native_directory_workspace327_check", status, detail)
    info["ramwork_recomputed"] = detail["work_recomputed"]
    if status:
        return finish(status, "ram-refusal")
    info["ram_record_admitted"] = True
    if entry == "prepare":
        expected = canonical_record(packet)
        after[1] = expected + before[1][RECORD_BYTES:]
        info.update(record_cleared=True, complete_input_snapshot_copied=True,
                    private_table_bodies_written=2, record_header_written=True,
                    model_record_prepared=True)
        return finish(0, "prepared")
    record = before[1][:RECORD_BYTES]
    info["complete_header_compared"] = True
    if record[:HEADER_BYTES] != canonical_header(packet):
        return finish(ERR_IO, "record-header")
    info["complete_snapshot_compared"] = True
    if record[SNAPSHOT_AT:SNAPSHOT_AT + INPUT_BYTES] != packet:
        return finish(ERR_STALE, "snapshot")
    for task, expected in enumerate(canonical_tables(packet)):
        start = TABLE_OFFSETS[task]
        actual_words = struct.unpack("<3072Q", record[start:start + TABLE_BYTES])
        expected_words = struct.unpack("<3072Q", expected)
        for index, (actual, wanted) in enumerate(zip(actual_words, expected_words, strict=True)):
            info["model_table_word_comparisons"][task] = index + 1
            if actual != wanted:
                return finish(ERR_IO, "table" + str(task))
    info["model_record_validated"] = True
    return finish(0, "checked")
