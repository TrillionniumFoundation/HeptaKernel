#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte relation for retirement-aware workspace proposals.

The three phase values and all addresses are supplied data. This model does not
interpret HIA, execute providers, observe CR3, retire aliases, install tables,
grant a lease, zero pages, or authorize a commit. Original pure mapping models
retain their full ordinary error and RAM-work effects.
"""
from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import default_task_workspace_mapping_oracle as mapping_model

MODEL_SCHEMA = "heptakernel.default-task-workspace-retirement-owner-v2-model.v1"
SOURCE_CHECKPOINT = "3898ab91cedf022729c9b42bac15fae7baeb63d6"
QUALIFICATION = "SOURCE_ONLY_NOT_EXECUTED"
NATIVE_OBJECT_PINS = dict.fromkeys(
    ("caller", "workspace_mapping", "workspace_ram", "initial_paging",
     "domain_owner", "e820", "reservation"), "PENDING")
MASK = (1 << 64) - 1
PAGE, TABLE_BYTES, TABLE_WORDS = 4096, 24576, 3072
INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES = 320320, 369728, 24576
PHASE_HEADER_BYTES, MAPPING_AT, MAPPING_BYTES = 64, 64, 271104
ORIGINAL_AT, ORIGINAL_BYTES = 320, 221696
INITIAL_OFFSETS = (106944, 197312)
MAPPED_OFFSETS = (222016, 246592)
CURRENT_OFFSETS = (271168, 295744)
SNAPSHOT_AT, CANDIDATE_OFFSETS = 256, (320576, 345152)
INPUT_MAGIC, RECORD_MAGIC = 3544425623663692616, 3544425619368725320
INITIAL, RETIRED_UNMAPPED, RETIRED_MAPPED = 0, 1, 2
LOADER_WORDS = tuple(range(1552, 1557))
WORKSPACE_FIRST, WORKSPACE_AFTER = 1568, 1824
GUARD_WORDS = (1567, 1824)
PHASE_NAMES = ("INITIAL_LOADING", "RETIRED_UNMAPPED", "RETIRED_MAPPED")
SIZES = {
    "check": (INPUT_BYTES, RAMWORK_BYTES),
    "prepare": (INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES),
    "validate": (INPUT_BYTES, RECORD_BYTES, RAMWORK_BYTES),
}
EXPORTS = {entry: "native_default_task_workspace_retirement_" + entry for entry in SIZES}
MUTABLE_INDICES = {"check": (1,), "prepare": (1, 2), "validate": (2,)}
ERR_INVALID, ERR_IO, ERR_STALE, ERR_SCOPE = -22, -5, -11, -95
INPUT_REGIONS = (
    ("phase_header", 0, 64), ("mapping_record", 64, 271104),
    ("current0", 271168, 24576), ("current1", 295744, 24576),
)
RECORD_REGIONS = (
    ("header", 0, 256), ("snapshot", 256, 320320),
    ("candidate0", 320576, 24576), ("candidate1", 345152, 24576),
)
SOURCE_IDENTITIES = {
    "tests/fixtures/default_task_workspace_retirement_a441.hepta": {
        "bytes": 31363,
        "sha256": "5b95fc8ff2612325bb38ef5326920eda65f053fe6c15287d0b398383aa8d0c1b",
        "git_blob_sha1": "f23e425ea8298b6e3ab63f6c881b7971cd84a886"
    },
    "tests/fixtures/default_task_workspace_retirement_a441_abi.json": {
        "bytes": 54345,
        "sha256": "350e51cdf6c4ee1456181c3e8a0a18bbceaf32742bc3a183814c13eb32cfe7be",
        "git_blob_sha1": "10b7469eef816061a2327d13a9b97ade1e2a2332"
    },
    "tests/fixtures/default_task_workspace_retirement_a441.md": {
        "bytes": 22233,
        "sha256": "594190a23be8da57507c03a272f71cbfd4008e4e8e58f8be0360507c40a65cb3",
        "git_blob_sha1": "60f1c91cdb09fdfa30904d3c4ed64c5d139abc2a"
    },
    "src/disk_init_loader_alias_retire.hepta": {
        "bytes": 44188,
        "sha256": "5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec",
        "git_blob_sha1": "1e2f52ff0f35405e262c0940087efb0a3f42c5a5"
    },
    "tests/fixtures/disk_init_runtime_support_a441.py": {
        "bytes": 74358,
        "sha256": "9111b74f841232e112f9cfd5a475cb780634b4a95728ada0c6d06d2aab6dd571",
        "git_blob_sha1": "4540d705d7ec0c66839d08c68a771f5398707770"
    }
}
MODEL_SOURCE_IDENTITIES = {
    **mapping_model.MODEL_SOURCE_IDENTITIES,
    **{
    "tests/default_task_workspace_mapping_oracle.py": {
        "bytes": 18665,
        "sha256": "dd626ca35aea94afbd8ce52a681cfe53ba3f4f43ebbbcac02b36fb60bf70ef98",
        "git_blob_sha1": "9bbabcb19549c16c04adfc25269e4f7b25c5cc8b"
    },
    "tests/default_task_workspace_mapping_cases.py": {
        "bytes": 38269,
        "sha256": "3be4761c110caac27fe46d5baec1b719223fad06172c1af2824cc6629350bf23",
        "git_blob_sha1": "2e8983876da81e8c069a6de7896eafb26006ca99"
    }
},
}
MODEL_DOCUMENT_IDENTITIES = {
    **mapping_model.MODEL_DOCUMENT_IDENTITIES,
    **{
    "tests/fixtures/default_task_workspace_mapping_a441_model.md": {
        "bytes": 17820,
        "sha256": "af95c7201f52253da2400699cc4eff4228dc21f7bc59567c0dd6df163c18a366",
        "git_blob_sha1": "03a5b0edf7db373566148b30226294d0b294f5a3"
    }
},
}
u64, put64, words = mapping_model.u64, mapping_model.put64, mapping_model.words
pattern, changed, toggled = mapping_model.pattern, mapping_model.changed, mapping_model.toggled


def source_identities():
    """Exact transitive closure, including both unchanged historical relations."""
    result = {}
    for group in (mapping_model.source_identities(), SOURCE_IDENTITIES,
                  MODEL_SOURCE_IDENTITIES, MODEL_DOCUMENT_IDENTITIES):
        for path, expected in group.items():
            assert path not in result or result[path] == expected, path
            result[path] = dict(expected)
    return result


def verify_source_files(repository_root):
    """Read complete bytes explicitly; no import-time reads or native loader."""
    root = Path(repository_root)
    observed = {}
    for relative, expected in sorted(source_identities().items()):
        raw = (root / relative).read_bytes()
        actual = {
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob_sha1": hashlib.sha1(
                b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw
            ).hexdigest(),
        }
        assert actual == expected, (relative, actual, expected)
        observed[relative] = actual
    return observed


def allowed_current_values(expected, index):
    """Finite set of original allowed data values, independent of HIA masking.

    Initial admission makes every present directory entry a huge leaf except
    the low-PT parent; the canonical PS flag selects this distinction. The
    classification uses the expected topology, never a changed actual word.
    All absent words have exactly one allowed representation: zero.
    """
    assert 0 <= index < TABLE_WORDS and 0 <= expected <= MASK
    if expected == 0:
        return frozenset((0,))
    table = index // 512
    leaf = (table == 2 and bool(expected & 128)) or table in (3, 5)
    additions = (0, 32, 64, 96) if leaf else (0, 32)
    return frozenset(expected | bits for bits in additions)


def expected_current_tables(packet):
    """Complete canonical relation for both supplied phases, no admission."""
    assert len(packet) == INPUT_BYTES
    phases = (u64(packet, 24), u64(packet, 32))
    assert all(phase in (0, 1, 2) for phase in phases)
    result = []
    for task, phase in enumerate(phases):
        start = MAPPED_OFFSETS[task] if phase == RETIRED_MAPPED else INITIAL_OFFSETS[task]
        table = list(struct.unpack("<3072Q", packet[start:start + TABLE_BYTES]))
        if phase != INITIAL:
            for index in LOADER_WORDS:
                table[index] = 0
        result.append(tuple(table))
    return tuple(result)


def phase_input(mapping_record, phases=(1, 1), ad_mode=0):
    """Synthetic fixture constructor; it neither checks nor authenticates data.

    ad_mode 0/1/2/3 chooses no bits, A, allowed D, or allowed A/D in every
    expected present entry. Absent entries and retired aliases remain zero.
    """
    mapping_record = bytes(mapping_record)
    phases = tuple(phases)
    assert len(mapping_record) == MAPPING_BYTES and len(phases) == 2
    assert all(phase in (0, 1, 2) for phase in phases) and ad_mode in range(4)
    header = words(INPUT_MAGIC, 1, INPUT_BYTES, *phases, TABLE_BYTES, 2, 0)
    packet = bytearray(header + mapping_record + bytes(2 * TABLE_BYTES))
    for task, reference in enumerate(expected_current_tables(packet)):
        table = []
        for index, value in enumerate(reference):
            allowed = allowed_current_values(value, index)
            requested = (0, 32, 64, 96)[ad_mode]
            selected = 0 if value == 0 else value | requested
            # A parent permits only A; the D-only fixture leaves it unchanged.
            if selected not in allowed:
                selected = value | (requested & 32)
            assert selected in allowed
            table.append(selected)
        packet[CURRENT_OFFSETS[task]:CURRENT_OFFSETS[task] + TABLE_BYTES] = words(*table)
    assert len(packet) == INPUT_BYTES
    return bytes(packet)


def canonical_header():
    values = (
        RECORD_MAGIC, 1, RECORD_BYTES, INPUT_BYTES, 256, INPUT_BYTES, 320576,
        CANDIDATE_OFFSETS[0], CANDIDATE_OFFSETS[1], TABLE_BYTES, TABLE_WORDS,
        2, 1, 2, 0x620000, 0x720000, 1048576, WORKSPACE_FIRST, 256,
        1552, 5, GUARD_WORDS[0], GUARD_WORDS[1], MAPPING_BYTES,
        0, 0, 0, 0, 0, 0, 0, 0,
    )
    assert len(values) == 32
    return words(*values)


def candidate_tables(packet):
    """Keep all retired source words; substitute only the 256 workspace words.

    Outside this exact interval every current A/D bit is retained. Inside it,
    the checked original mapping supplies canonical bits without A/D. The
    five loader words are outside the substitution and remain absent.
    """
    assert len(packet) == INPUT_BYTES
    result = []
    first_byte, after_byte = WORKSPACE_FIRST * 8, WORKSPACE_AFTER * 8
    for task in range(2):
        current_at, mapped_at = CURRENT_OFFSETS[task], MAPPED_OFFSETS[task]
        table = bytearray(packet[current_at:current_at + TABLE_BYTES])
        table[first_byte:after_byte] = packet[mapped_at + first_byte:mapped_at + after_byte]
        result.append(bytes(table))
    return tuple(result)


def canonical_record(packet):
    """Expected private bytes, even when used to construct a refused fixture."""
    packet = bytes(packet)
    assert len(packet) == INPUT_BYTES
    first, second = candidate_tables(packet)
    result = canonical_header() + packet + first + second
    assert len(result) == RECORD_BYTES
    return result


def predict(entry, roots, lengths=None):
    """Return full u64, every allocated post-root and explicitly modeled detail."""
    if entry not in SIZES:
        raise ValueError("unknown workspace-retirement entry")
    before = tuple(bytes(root) for root in roots)
    sizes = SIZES[entry]
    declared = tuple(sizes if lengths is None else lengths)
    if (len(before) != len(sizes) or len(declared) != len(sizes)
            or any(type(length) is not int or not 0 <= length <= len(root)
                   or len(root) < size
                   for root, length, size in zip(before, declared, sizes, strict=True))):
        raise ValueError("all declared views require fully allocated ordinary backing")
    after = list(before)
    work_index = len(sizes) - 1
    info = {
        "schema": MODEL_SCHEMA, "entry": entry, "stage": "shape",
        "model_import_path": [], "provider_results": [],
        "modeled_direct_provider_calls": 0, "observed_import_calls": False,
        "phase_header_admitted": False, "phase_pair": None,
        "mapping_admitted": False, "current_tables_admitted": [False, False],
        "model_current_word_comparisons": [0, 0],
        "model_current_ad_words": [0, 0],
        "both_retired_unmapped": False,
        "record_cleared": False, "complete_input_snapshot_copied": False,
        "private_table_bodies_written": 0, "record_header_written": False,
        "model_state_checked": False, "model_record_prepared": False,
        "model_record_validated": False,
        "model_record_header_words_compared": 0,
        "complete_snapshot_compared": False,
        "model_candidate_word_comparisons": [0, 0],
        "ramwork_recomputed": False, "ramwork_changed": False,
        "readonly_nested_views_overlap_as_data": True,
        "nested_mapping_snapshot_is_independent_current_authority": False,
        "model_only": True, "physical_addresses_are_data": True,
        "intermediate_publication_observed": False,
        "actual_boot_authenticated": False, "actual_task_authenticated": False,
        "actual_physical_ownership": False, "actual_cr3_observed": False,
        "actual_alias_retirement": False, "actual_mapping_activated": False,
        "actual_guard_page_installed": False, "actual_workspace_lease": False,
        "actual_zero_completed": False, "actual_commit": False,
        "actual_syscall_completed": False, "legacy_privileged_compatibility": False,
        "actual_native_entries": 0, "actual_provider_entries": 0,
        "actual_privileged_entries": 0, "actual_guest_executions": 0,
        "new_fault_or_protected_memory_probes": 0,
        "modified_machine_code_executions": 0,
    }

    def finish(code, stage):
        code &= MASK
        info["stage"] = stage
        info["modeled_direct_provider_calls"] = len(info["model_import_path"])
        info["ramwork_changed"] = after[work_index] != before[work_index]
        info["record_changed"] = entry != "check" and after[1] != before[1]
        info["readonly_roots_unchanged"] = all(
            after[index] == before[index]
            for index in range(len(sizes)) if index not in MUTABLE_INDICES[entry])
        info["all_allocation_tails_unchanged"] = all(
            after[index][size:] == before[index][size:]
            for index, size in enumerate(sizes))
        assert info["readonly_roots_unchanged"] and info["all_allocation_tails_unchanged"]
        if code and entry == "prepare":
            assert after[1] == before[1]
        return code, tuple(after), info

    if declared != sizes:
        return finish(ERR_INVALID, "shape")
    packet = before[0][:INPUT_BYTES]
    header = struct.unpack("<8Q", packet[:PHASE_HEADER_BYTES])
    if (header[:3] != (INPUT_MAGIC, 1, INPUT_BYTES)
            or header[3] > 2 or header[4] > 2
            or header[5:] != (TABLE_BYTES, 2, 0)):
        return finish(ERR_INVALID, "phase-header")
    info["phase_header_admitted"] = True
    info["phase_pair"] = [header[3], header[4]]
    nested_roots = (
        packet[ORIGINAL_AT:ORIGINAL_AT + ORIGINAL_BYTES],
        packet[MAPPING_AT:MAPPING_AT + MAPPING_BYTES], before[work_index])
    status, returned, detail = mapping_model.predict("check", nested_roots)
    assert returned[:2] == nested_roots[:2]
    after[work_index] = returned[2]
    info["model_import_path"].append("native_default_task_workspace_mapping_check")
    info["provider_results"].append({
        "name": "native_default_task_workspace_mapping_check",
        "return_u64_decimal": str(status), "return_u64_le_hex": words(status).hex(),
        "model_stage": detail["stage"], "nested_model": mapping_model._wire(detail),
        "observed_import": False,
    })
    info["ramwork_recomputed"] = detail["ramwork_recomputed"]
    if status:
        return finish(status, "mapping-refusal")
    info["mapping_admitted"] = True
    for task, expected_words in enumerate(expected_current_tables(packet)):
        at = CURRENT_OFFSETS[task]
        actual_words = struct.unpack("<3072Q", packet[at:at + TABLE_BYTES])
        for index, (actual, expected) in enumerate(zip(actual_words, expected_words, strict=True)):
            info["model_current_word_comparisons"][task] = index + 1
            if actual not in allowed_current_values(expected, index):
                info["current_mismatch"] = {
                    "task": task, "index": index, "actual_u64_decimal": str(actual),
                    "expected_u64_decimal": str(expected)}
                return finish(ERR_IO, "current" + str(task))
            info["model_current_ad_words"][task] += actual != expected
        info["current_tables_admitted"][task] = True
    info["model_state_checked"] = True
    info["both_retired_unmapped"] = header[3:5] == (1, 1)
    if entry == "check":
        return finish(0, "checked")
    if not info["both_retired_unmapped"]:
        return finish(ERR_SCOPE, "scope")
    if entry == "prepare":
        after[1] = canonical_record(packet) + before[1][RECORD_BYTES:]
        info.update(record_cleared=True, complete_input_snapshot_copied=True,
                    private_table_bodies_written=2, record_header_written=True,
                    model_record_prepared=True)
        return finish(0, "prepared")
    record = before[1][:RECORD_BYTES]
    for index, (actual, expected) in enumerate(zip(
            struct.unpack("<32Q", record[:256]),
            struct.unpack("<32Q", canonical_header()), strict=True)):
        info["model_record_header_words_compared"] = index + 1
        if actual != expected:
            return finish(ERR_IO, "record-header")
    info["complete_snapshot_compared"] = True
    if record[SNAPSHOT_AT:SNAPSHOT_AT + INPUT_BYTES] != packet:
        return finish(ERR_STALE, "snapshot")
    for task, expected in enumerate(candidate_tables(packet)):
        at = CANDIDATE_OFFSETS[task]
        actual_words = struct.unpack("<3072Q", record[at:at + TABLE_BYTES])
        for index, (actual, wanted) in enumerate(zip(
                actual_words, struct.unpack("<3072Q", expected), strict=True)):
            info["model_candidate_word_comparisons"][task] = index + 1
            if actual != wanted:
                return finish(ERR_IO, "candidate" + str(task))
    info["model_record_validated"] = True
    return finish(0, "validated")
