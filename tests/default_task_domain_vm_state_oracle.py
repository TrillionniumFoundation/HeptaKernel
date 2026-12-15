#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary byte model for domain VM state consistency.

This model does not interpret HIA or perform a syscall, page walk, allocation,
commit, physical access or hardware observation. A candidate stage is only a
relation between controlled records; it is never a transaction authorization.
"""
from __future__ import annotations

import struct
import default_task_domain_paging_oracle as paging_model
import default_task_domain_owner_oracle as owner_model

MASK, PAGE, NX = (1 << 64) - 1, 4096, 1 << 63
CONFIG_BYTES, IMAGE_BYTES, CONTEXT_BYTES = 64, 24704, 122880
PAGING_PREFIX_BYTES, DOMAIN_BYTES, OWNER_BYTES = 65600, 16384, 4640
DOMAIN_AT, LIVE_AT, STAGED_AT = 40960, 4096, 12288
BOOK_AT, STAGED_BOOK_AT = 8192, 16384
BANKS = (32768, 36864)
ANONYMOUS_BASE = 0x40200000
HEADER_MAGIC = int.from_bytes(b"HKDVMC01", "little")
STATE_MAGIC = int.from_bytes(b"HKDVMS01", "little")
SIZES = {
    "init": (CONFIG_BYTES, IMAGE_BYTES, CONTEXT_BYTES),
    "check": (CONFIG_BYTES, CONTEXT_BYTES),
    "stage_check": (CONFIG_BYTES, CONTEXT_BYTES),
}
EXPORTS = {
    "init": "native_default_task_domain_vm_state_init",
    "check": "native_default_task_domain_vm_state_check",
    "stage_check": "native_default_task_domain_vm_state_stage_check",
}
ERR_INVALID, ERR_BUSY, ERR_IO, ERR_OVERFLOW = -22, -16, -5, -75
SOURCE_SHA256 = "13b1d5eb9032bfa6da5333da353cb043e0e17d66fd6d3e4ac8783401576e031e"
ABI_SHA256 = "dc7a97ef1b3fc5d6b2e603a129d9cea00f1bc83cb8f1e67326ae5aaf00febf7b"
PAGING_SOURCE_SHA256 = paging_model.SOURCE_SHA256
OWNER_SOURCE_SHA256 = owner_model.SOURCE_SHA256
PAGING_CHECK = "native_default_task_domain_paging_check"
OWNER_CHECK = "native_default_task_domain_owner_check"
u64, words, put64 = owner_model.u64, owner_model.words, owner_model.put64
changed, toggled, pattern = owner_model.changed, owner_model.toggled, owner_model.pattern


def header_record(config, domain):
    """Construct the full 32-word identity from record meanings, not HIA CFG."""
    version, first, last, image, copy, guard, context, slot = struct.unpack("<8Q", config)
    assert version == 1 and slot in (0, 1)
    return words(
        HEADER_MAGIC, 1, first, last, image, image + PAGE, image + 2 * PAGE,
        image + 4 * PAGE, context, 40960, context + BANKS[0], context + BANKS[1],
        ANONYMOUS_BASE, 64, u64(domain, 24), u64(domain, 32),
        context + DOMAIN_AT, DOMAIN_BYTES, context + LIVE_AT, OWNER_BYTES,
        4096, 544, PAGE, u64(domain, 16), copy, guard, IMAGE_BYTES, CONTEXT_BYTES,
        u64(domain, 40), u64(domain, 48), u64(domain, 64), 0)


def state_record(domain, generation, anonymous_count, history=None):
    """Serialize synthetic state data; this is not an observed operation."""
    assert 1 <= generation <= MASK
    assert 0 <= anonymous_count <= u64(domain, 64)
    if history is None:
        history = (0, 0, 0, 0) if generation == 1 else (0, 11, 0, 1)
    result, kind, first, count = history
    commits = generation - 1
    return words(STATE_MAGIC, 1, generation, commits % 2, u64(domain, 40),
                 u64(domain, 48), anonymous_count, u64(domain, 64) - anonymous_count,
                 result, kind, first, count, commits, 0, 0, 0)


def table_record(owner, permission=3, accessed_dirty=0):
    """Build an inactive logical table from all 64 independent owner slots."""
    assert permission in (0, 1, 3) and accessed_dirty in (0, 32, 64, 96)
    frames = struct.unpack("<64Q", owner[4128:4640])
    entries = [(frame | NX | 4 | permission | accessed_dirty) if frame else 0
               for frame in frames]
    return words(*(entries + [0] * (512 - len(entries))))


def _state_valid(domain, context):
    state = struct.unpack("<16Q", context[256:384])
    (magic, version, generation, bank, used, arenas, count, free,
     result, kind, first, length, commits, reserved0, reserved1, reserved2) = state
    frames = struct.unpack("<64Q", context[8224:8736])
    initial_free = u64(domain, 64)
    if not (
        magic == STATE_MAGIC and version == 1 and generation >= 1
        and bank in (0, 1) and generation == u64(context, 8208)
        and used == u64(domain, 40) and arenas == u64(domain, 48)
        and count <= initial_free and free == initial_free - count
        and count == sum(frame != 0 for frame in frames)
        and commits == generation - 1 and bank == commits % 2
        and reserved0 == reserved1 == reserved2 == 0
    ):
        return False
    if generation == 1:
        return count == result == kind == first == length == 0
    if kind not in (9, 10, 11) or first >= 64 or not 1 <= length <= 64 - first:
        return False
    if kind == 9:
        return result == ANONYMOUS_BASE + first * PAGE
    if kind == 10:
        return result in (0, (-12) & MASK)
    return result == 0


def _table_matches(owner, table):
    """All 512 entries: exact frame/fixed bits and the allowed P/W/A/D set."""
    owners = struct.unpack("<64Q", owner[4128:4640])
    entries = struct.unpack("<512Q", table)
    for index, entry in enumerate(entries):
        frame = owners[index] if index < 64 else 0
        if frame == 0:
            if entry != 0:
                return False
        elif (entry & (MASK ^ 0x63)) != (frame | NX | 4) or entry & 3 == 2:
            return False
    return True


def predict(entry, bodies, lengths=None):
    """Return a full-u64 result, complete allocated roots and JSON-native info."""
    if entry not in SIZES:
        raise ValueError("unknown domain VM-state entry")
    sizes = SIZES[entry]
    before = tuple(bytes(body) for body in bodies)
    declared = sizes if lengths is None else tuple(lengths)
    if (len(before) != len(sizes) or len(declared) != len(sizes)
            or any(not isinstance(length, int) or not 0 <= length <= MASK
                   or len(body) < max(size, length)
                   for body, size, length in zip(before, sizes, declared, strict=True))):
        raise ValueError("every modeled view requires complete ordinary backing")
    info = dict(
        model_only=True, stage="shape", model_import_path=[], model_provider_results=[],
        modeled_direct_provider_calls=0, observed_import_calls=False,
        vm_initialized=False, vm_check_passed=False, vm_stage_check_passed=False,
        current_admitted=False, stage_consistent=False, stage_commit_authorized=False,
        owner_admitted=False, candidate_owner_admitted=False,
        initial_paging_admitted=False, physical_addresses_are_data=True,
        actual_activation=False, intermediate_publication_observed=False,
        history_is_observed_execution=False, full_linux_acceptance="HOLD")

    def finish(code, stage, after=before):
        info["stage"] = stage
        info["modeled_direct_provider_calls"] = len(info["model_import_path"])
        return code & MASK, after, info

    def owner_check(context, offset, label):
        domain = context[DOMAIN_AT:DOMAIN_AT + DOMAIN_BYTES]
        owner = context[offset:offset + OWNER_BYTES]
        info["model_import_path"].append(OWNER_CHECK)
        code, unchanged, observed_model = owner_model.predict("domain_check", (domain, owner))
        assert unchanged == (domain, owner)
        info["model_provider_results"].append(dict(
            symbol=OWNER_CHECK, root=label, result_u64=code,
            model_stage=observed_model["stage"]))
        return code

    if declared != sizes:
        return finish(ERR_INVALID, "shape")
    config = before[0][:CONFIG_BYTES]
    if entry == "init":
        image, context = before[1][:IMAGE_BYTES], before[2][:CONTEXT_BYTES]
        provider_roots = (config, context[:PAGING_PREFIX_BYTES], image)
        info["model_import_path"].append(PAGING_CHECK)
        code, unchanged, paging_info = paging_model.predict("check", provider_roots)
        assert unchanged == provider_roots
        info["model_provider_results"].append(dict(
            symbol=PAGING_CHECK, root="initial-paging", result_u64=code,
            model_stage=paging_info["stage"]))
        info["model_transitive_import_path"] = list(paging_info["model_import_path"])
        info["owner_admitted"] = paging_info["owner_admitted"]
        if code:
            return finish(code, "paging-refusal")
        info["initial_paging_admitted"] = True
        if any(context[:4096]) or any(context[8736:40960]):
            return finish(ERR_BUSY, "initial-targets-busy")
        domain = context[DOMAIN_AT:DOMAIN_AT + DOMAIN_BYTES]
        result = bytearray(before[2])
        result[STAGED_AT:STAGED_AT + OWNER_BYTES] = context[LIVE_AT:LIVE_AT + OWNER_BYTES]
        result[:256] = header_record(config, domain)
        result[256:384] = state_record(domain, 1, 0)
        info.update(vm_initialized=True, model_final_write_ranges=[[0, 384], [12288, 16928]],
                    initial_candidate_is_next_generation=False)
        return finish(0, "initialized", (before[0], before[1], bytes(result)))

    context = before[1][:CONTEXT_BYTES]
    resources = paging_model._configuration(config)
    if resources is None:
        return finish(ERR_INVALID, "config")
    info["model_config_resources"] = resources
    code = owner_check(context, LIVE_AT, "current")
    if code:
        return finish(code, "current-owner-refusal")
    info["owner_admitted"] = True
    domain = context[DOMAIN_AT:DOMAIN_AT + DOMAIN_BYTES]
    if u64(config, 56) != u64(domain, 16) or context[:256] != header_record(config, domain):
        return finish(ERR_INVALID, "header")
    if not _state_valid(domain, context):
        return finish(ERR_IO, "state")
    generation, bank = u64(context, 272), u64(context, 280)
    live = context[LIVE_AT:LIVE_AT + OWNER_BYTES]
    if not _table_matches(live, context[BANKS[bank]:BANKS[bank] + PAGE]):
        return finish(ERR_IO, "current-table")
    info.update(current_admitted=True, model_generation=generation, model_selected_bank=bank)
    if entry == "check":
        info["vm_check_passed"] = True
        return finish(0, "current-checked")
    if generation == MASK:
        return finish(ERR_OVERFLOW, "generation-exhausted")
    code = owner_check(context, STAGED_AT, "candidate")
    if code:
        return finish(code, "candidate-owner-refusal")
    info["candidate_owner_admitted"] = True
    if u64(context, STAGED_BOOK_AT + 16) != generation + 1:
        return finish(ERR_IO, "candidate-generation")
    candidate = context[STAGED_AT:STAGED_AT + OWNER_BYTES]
    opposite = BANKS[1 - bank]
    if not _table_matches(candidate, context[opposite:opposite + PAGE]):
        return finish(ERR_IO, "candidate-table")
    info.update(vm_stage_check_passed=True, stage_consistent=True)
    return finish(0, "candidate-consistent")
