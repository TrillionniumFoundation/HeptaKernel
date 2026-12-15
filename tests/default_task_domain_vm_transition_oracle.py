#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-byte relation for conditional VM transitions.

No HIA interpreter, native loader, physical dereference, zero terminal or
transaction publisher is imported. The original PMM relation is the prior
independent arena/set model; map and shadow use ledger/table mathematics.
"""
from __future__ import annotations
import struct
import default_task_domain_vm_request_oracle as request_model
import default_task_domain_vm_state_oracle as state_model
import default_task_domain_owner_oracle as owner_model
import default_task_pool_pair_oracle as pool_model

MASK, PAGE, NX = (1 << 64) - 1, 4096, 1 << 63
ENVELOPE_BYTES, CURRENT_BYTES = 128, 122880
PROPOSAL_BYTES, BUNDLE_BYTES = 524288, 1048576
INNER_AT, INNER_BYTES, CONTEXT_AT = 256, 127872, 128128
COUNTS_AT, ROWS_AT, ROW_STRIDE, ROW_COUNT = 251008, 251136, 4224, 64
PADDING_AT, PADDING_BYTES = 521472, 2816
INITIAL_METADATA_AT = 123488
MAGIC = int.from_bytes(b"HKDVTP01", "little")
SIZES = {"prepare": (128, 122880, 524288), "validate": (128, 122880, 1048576)}
EXPORTS = {
    "prepare": "native_default_task_domain_vm_transition_prepare",
    "validate": "native_default_task_domain_vm_transition_validate",
}
SOURCE_CHECKPOINT = "2100c3e1de6f0b8215dea9e0c27cafa8c03d9f68"
SOURCE_SHA256 = "05cbba4ca28d14fcbe21789a268e05286e8d59b02aeaa2a09def256fca6ecaae"
SOURCE_GIT_BLOB = "21db43bee5a9008a680cc31e96055f4e440c6fce"
ABI_SHA256 = "a86ae3ae9f9f628ea314f0f8b4864897426a686ecac4c7f0c4fa6f6450a4f9fd"
ABI_GIT_BLOB = "84f171f68114cca04e28912a888af5888fc6afff"
REQUEST_SOURCE_SHA256 = "26fd1b1e19864d0262eddaaea506e634882ee8edc1236e4f98af7952f97cb3d9"
REQUEST_ABI_SHA256 = "d985e3e309de22f02c6702199296deaac8ecad8278be5523bfd59a3b1795431a"
STATE_SOURCE_SHA256 = "087042c4adb6a4e8d15a8f52b962334a94d71154f35503c75f3e1ee75204522e"
STATE_ABI_SHA256 = "ebc35b4fc58f9e33bb52a442dcf494a3cbf08d7b32b6013c3e87db62119b4214"
PMM_SOURCE_SHA256 = "d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c"
PMM_SOURCE_GIT_BLOB = "05c6ff5f9a0b51c824bfe425713aac375992d8b6"
MAP_SOURCE_SHA256 = "8957d25ab00d45aecdded792b89040804f618d493fed9e35a5c1abfa034d088a"
MAP_SOURCE_GIT_BLOB = "0d384efbc7d92e1ff6ffbcada1fb5be83343c2ce"
SHADOW_SOURCE_SHA256 = "ac27706cba785171bcec24c4f8a2face853f54e29e4c5e014b9bdee8e4f5d9ba"
SHADOW_SOURCE_GIT_BLOB = "fe90088d02b1ae217f12d2c6ba182f16792a393f"
MODEL_DEPENDENCIES = tuple("tests/" + name + ".py" for name in (
    "default_task_domain_vm_request_oracle", "default_task_domain_vm_request_cases",
    "default_task_domain_vm_state_oracle", "default_task_domain_vm_state_cases",
    "default_task_domain_paging_oracle", "default_task_domain_paging_cases",
    "default_task_domain_owner_oracle", "default_task_domain_owner_cases",
    "default_task_pool_pair_oracle", "default_task_pool_pair_cases",
))
MODEL_SOURCE_IDENTITIES = {
    "tests/default_task_domain_vm_request_oracle.py": {
        "bytes": 11908,
        "sha256": "6c2fcb642f7172140757d8daaa745ac3b8880dd611876474401c093d01a9ae4f",
        "git_blob": "3f1b0f89642c12e946d4548a6473a1bc97ff9ab9"
    },
    "tests/default_task_domain_vm_request_cases.py": {
        "bytes": 43707,
        "sha256": "e03440a718b04023ad09508179d32eb1b3937794bb0a6f1267874a42ca8635c5",
        "git_blob": "14dbf211400e56c28d35e454bb27670df6bd0a01"
    },
    "tests/default_task_domain_vm_state_oracle.py": {
        "bytes": 10722,
        "sha256": "2761c513443bcfeaa752da97187d6e3138bae570e3302314750b3fe8883f9d14",
        "git_blob": "01810d32c3bfbf0b13da337318861c37f553ce25"
    },
    "tests/default_task_domain_vm_state_cases.py": {
        "bytes": 38877,
        "sha256": "af7b3234e294a931789ab496224f2ab04821961bb68ce87f4c62d099199bca7a",
        "git_blob": "4af1199c59d21e742c9b6289de20a5835f13dfd7"
    },
    "tests/default_task_domain_paging_oracle.py": {
        "bytes": 8036,
        "sha256": "26ca34225d4df3e6fdac36661fdbfbf8a25aeeff6def4149fd609a353cb85b9e",
        "git_blob": "285eabaf5859c436aba1370ce2d64166c0f5f5f6"
    },
    "tests/default_task_domain_paging_cases.py": {
        "bytes": 28345,
        "sha256": "507bc0f16ff8d2aa9f4c357bbfc62a1fa2787709128d3f93d3ddbf36e34e25b4",
        "git_blob": "38708401cde571823ef87c051b166a352620d570"
    },
    "tests/default_task_domain_owner_oracle.py": {
        "bytes": 14929,
        "sha256": "6582a7ddeb7a5b5e02c28a11665e2843e5508525b4b2a5d2d886a131ee5059d3",
        "git_blob": "1317755393f171f70a79cfa27a83c77d55811519"
    },
    "tests/default_task_domain_owner_cases.py": {
        "bytes": 30251,
        "sha256": "61604418f13b82c14ed4dcea63b579510e26d14bc46111d7ce4a23ab8c9ff1a1",
        "git_blob": "0a0ddbaf0dd3380671fc014eec274d5c081d5af7"
    },
    "tests/default_task_pool_pair_oracle.py": {
        "bytes": 26379,
        "sha256": "0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4",
        "git_blob": "c96dc5e12b33124648e1a16e2d76aa9b3bc0481e"
    },
    "tests/default_task_pool_pair_cases.py": {
        "bytes": 37636,
        "sha256": "e42c7d1bcc5319989d42c5f765a0e1a4835bf8dcf6e15ef039fd52a3a8d6da85",
        "git_blob": "0d3031ef96f8ddeb2aa21f984509cc8d4493cb5e"
    }
}
assert request_model.SOURCE_SHA256 == REQUEST_SOURCE_SHA256
assert request_model.ABI_SHA256 == REQUEST_ABI_SHA256
assert state_model.SOURCE_SHA256 == STATE_SOURCE_SHA256
assert state_model.ABI_SHA256 == STATE_ABI_SHA256
u64, words, put64 = request_model.u64, request_model.words, request_model.put64
REQUEST = "native_default_task_domain_vm_request_prepare"
PAGES = "native_disk_init_pmm_pages"
MAP = "native_disk_init_anon_map"
OWNER = "native_default_task_domain_owner_check"
SHADOW = "native_disk_init_anon_shadow"
STAGE = "native_default_task_domain_vm_state_stage_check"
MAP_BITS = {1: NX | 3, 6: NX | 1, 7: NX, 8: 1, 9: 3}
PROTECT_BITS = {3: NX | 1, 4: NX | 3, 5: NX, 10: 1, 11: 3}


def _book(raw):
    frames = request_model._book_frames(bytes(raw))
    return None if frames is None else (u64(raw, 16), frames)


def map_relation(request, reply_before, book_before):
    """Full ordinary ledger relation; only operations 1..5 are called here."""
    request, reply_before, book_before = map(bytes, (request, reply_before, book_before))

    def result(status, value=-5, first=0, count=0, book=book_before):
        return status, words(status, value & MASK, first, count), book

    if len(reply_before) != 32:
        return 1, reply_before, book_before
    if len(request) < 8:
        return result(2)
    decoded = _book(book_before)
    if decoded is None:
        return result(4)
    generation, previous = decoded
    operation = u64(request, 0)
    if operation > 11:
        return result(3)
    if operation == 0:
        if len(request) != 64:
            return result(2)
        return request_model.phase0_reply(request, book_before)
    if len(request) < 32:
        return result(2)
    _, first, count, expected_generation = struct.unpack_from("<4Q", request)
    if first >= 64 or count < 1 or count > 64 - first:
        return result(6)
    expected_bytes = 32 + (8 * count if operation in MAP_BITS else 0)
    if len(request) != expected_bytes:
        return result(2)
    if expected_generation != generation:
        return result(9)
    if generation == MASK:
        return result(10, -75)
    selected = range(first, first + count)
    if operation in MAP_BITS:
        proposed = struct.unpack_from("<" + "Q" * count, request, 32)
        already_owned = {frame for frame in previous if frame}
        if (any(previous[index] for index in selected)
                or any(frame % PAGE or not request_model.FRAME_LOW <= frame < request_model.FRAME_HIGH
                       for frame in proposed)
                or len(set(proposed)) != count or already_owned.intersection(proposed)):
            return result(7)
    elif operation in PROTECT_BITS:
        proposed = previous[first:first + count]
        if any(frame == 0 for frame in proposed):
            return result(7)
    else:
        assert operation == 2
        proposed = (0,) * count
    following = list(previous)
    following[first:first + count] = proposed
    after = words(request_model.BOOK_MAGIC, 1, generation + 1, 64, *following)
    return result(0, generation + 1, first, count, after)


def shadow_relation(request, reply_before, table_before):
    """Whole original 5216/16/4096 ordinary shadow contract, all eleven modes."""
    request, reply_before, table_before = map(bytes, (request, reply_before, table_before))

    def refuse(status):
        return status, words(status, 0), table_before

    if len(reply_before) != 16:
        return 1, reply_before, table_before
    if len(request) != 5216:
        return refuse(2)
    if len(table_before) != PAGE:
        return refuse(3)
    old, new = _book(request[32:576]), _book(request[576:1120])
    if old is None or new is None:
        return refuse(4)
    operation, first, count, generation = struct.unpack_from("<4Q", request)
    if not (1 <= operation <= 11 and first < 64 and 1 <= count <= 64 - first):
        return refuse(5)
    old_generation, previous = old
    new_generation, following = new
    if generation == MASK or (old_generation, new_generation) != (generation, generation + 1):
        return refuse(5)
    selected = set(range(first, first + count))
    if any(previous[index] != following[index] for index in range(64) if index not in selected):
        return refuse(5)
    if operation in MAP_BITS:
        if any(previous[index] or following[index] == 0 for index in selected):
            return refuse(5)
    elif operation in PROTECT_BITS:
        if any(previous[index] == 0 or following[index] != previous[index] for index in selected):
            return refuse(5)
    elif any(following[index] != 0 for index in selected):
        return refuse(5)
    touched = (selected if operation in PROTECT_BITS else
               {index for index in selected if previous[index] != following[index]})
    if not touched:
        return refuse(5)
    entries = list(struct.unpack_from("<512Q", request, 1120))
    for index, entry in enumerate(entries):
        frame = previous[index] if index < 64 else 0
        if frame == 0:
            if entry:
                return refuse(6)
        elif entry & (MASK ^ (NX | 0x63)) != frame | 4 or entry & 3 == 2:
            return refuse(6)
    for index in touched:
        if operation in PROTECT_BITS:
            entries[index] = (entries[index] & (MASK ^ (NX | 3))) | PROTECT_BITS[operation]
        elif following[index]:
            entries[index] = following[index] | 4 | MAP_BITS[operation]
        else:
            entries[index] = 0
    return 0, words(0, len(touched)), words(*entries)


def allocation_transition(before, after, record):
    """The whole 4096-byte one-bit/free-word relation, with no bitmap shortcut."""
    before, after, record = map(bytes, (before, after, record))
    if len(before) != PAGE or len(after) != PAGE or len(record) != 64:
        return False
    arenas, ordinal = u64(before, 16), u64(record, 48)
    if not 1 <= arenas <= 32 or ordinal >= arenas or u64(record, 32) or u64(record, 56):
        return False
    begin = u64(before, 24 + 8 * ordinal)
    if begin > PAGE - 64:
        return False
    count, base, free = u64(before, begin + 8), u64(before, begin + 16), u64(before, begin + 32)
    address = u64(record, 40)
    if free == 0 or address % PAGE or not base <= address < ((base + count * PAGE) & MASK):
        return False
    index = (address - base) // PAGE
    byte, bit = begin + 64 + index // 8, 1 << (index % 8)
    if byte >= PAGE or before[byte] & bit:
        return False
    expected = bytearray(before)
    expected[byte] |= bit
    put64(expected, begin + 32, free - 1)
    return bytes(expected) == after


def _provider(info, symbol, result, width, **details):
    assert width in (32, 64) and 0 <= result < 1 << width
    info["model_import_path"].append(symbol)
    info["model_provider_results"].append(
        dict(symbol=symbol, result_u64=result, native_result_width=width, **details))


def _pmm(context, record, info, label):
    """Adapt only the exact used prefix; all unused metadata bytes survive."""
    full_before = bytes(context[12288:16384])
    arenas = u64(full_before, 16)
    if not 1 <= arenas <= 32:
        put64(record, 56, 4)
        return 4
    used = u64(full_before, 24 + 8 * arenas)
    if not 105 <= used <= PAGE:
        put64(record, 56, 4)
        return 4
    request = bytes(record[:32])
    raw, reply, after = pool_model.pages_operation(request, 24, full_before[:used])
    assert reply is not None and len(reply) == 24 and len(after) == used
    record[32:56] = reply
    put64(record, 56, raw)
    context[12288:12288 + used] = after
    _provider(info, PAGES, raw, 32, phase=label, exact_metadata_bytes=used,
              request_words=list(struct.unpack("<4Q", request)),
              reply_words=list(struct.unpack("<3Q", reply)))
    return raw


def _count(context, record, info, label):
    context[20480:24576] = context[12288:16384]
    record[:32] = words(2, 0, 0, 0)
    raw = _pmm(context, record, info, label)
    if (raw or u64(record, 32) or u64(record, 48) != MASK
            or context[20480:24576] != context[12288:16384]):
        return MASK
    return u64(record, 40)


def _step(context, operation, argument, info, ordinal):
    """Save an attempted row before accepting it; failed after-images remain."""
    record = bytearray(ROW_STRIDE)
    context[20480:24576] = context[12288:16384]
    before_metadata = bytes(context[20480:24576])
    record[:32] = words(operation, argument, 0, 0)
    put64(context, 9072, (u64(context, 9072) + 1) & MASK)
    raw = _pmm(context, record, info, "allocate" if operation == 0 else "release")
    after_metadata = bytes(context[12288:16384])
    record[128:4224] = after_metadata
    accepted = raw == 0 and u64(record, 32) == 0
    if accepted and operation == 0:
        accepted = allocation_transition(before_metadata, after_metadata, record[:64])
    elif accepted and operation == 1:
        accepted = (u64(record, 40) == argument
                    and allocation_transition(after_metadata, before_metadata, record[:64]))
    else:
        accepted = False
    info["model_step_results"].append(dict(
        ordinal=ordinal, proposal_offset=ROWS_AT + ordinal * ROW_STRIDE,
        operation=operation, argument_u64=argument, returned_u32=raw,
        reply_words=list(struct.unpack("<3Q", record[32:56])),
        before_metadata_source=(INITIAL_METADATA_AT if ordinal == 0
                                else ROWS_AT + (ordinal - 1) * ROW_STRIDE + 128),
        full_after_metadata_saved=True, transition_accepted=accepted))
    if not accepted:
        return (-5) & MASK, bytes(record)
    put64(context, 9080, (u64(context, 9080) + 1) & MASK)
    if operation == 0:
        record[64:128] = words(
            1, u64(record, 40), u64(record, 48), u64(context, 288),
            u64(context, 112), u64(context, 120), u64(context, 9072) - 1, 1)
        put64(context, 9088, (u64(context, 9088) + 1) & MASK)
    else:
        put64(context, 9096, (u64(context, 9096) + 1) & MASK)
    return 0, bytes(record)


def _prepare(envelope, current, info):
    proposal = bytearray(PROPOSAL_BYTES)
    info["private_proposal_written"] = True
    code, roots, nested = request_model.predict(
        "prepare", (envelope, current, bytes(INNER_BYTES)))
    assert roots[:2] == (envelope, current)
    proposal[INNER_AT:CONTEXT_AT] = roots[2]
    _provider(info, REQUEST, code, 64, model_stage=nested["stage"])
    info["model_nested_provider_paths"].append(dict(
        via=REQUEST, direct=list(nested["model_import_path"]),
        transitive=list(nested["model_transitive_import_path"])))
    info["current_admitted"] = nested["current_admitted"]
    if code:
        return code, bytes(proposal), "request-" + nested["stage"]

    context = bytearray(current)
    context[9072:9152] = bytes(80)
    inner = roots[2]
    for offset, value in {
        8: 1, 24: u64(inner, 24), 32: u64(inner, 56),
        40: u64(inner, 32), 48: u64(inner, 40), 56: u64(context, 272),
        72: u64(context, 288), 80: u64(context, 296), 88: u64(context, 184),
        96: u64(context, 312), 104: u64(context, 312), 208: u64(context, 304),
        232: 1, 240: PROPOSAL_BYTES,
    }.items():
        put64(proposal, offset, value)

    def finish(result, stage):
        for outer, diagnostic in ((112, 9072), (120, 9080), (128, 9088),
                                  (168, 9104), (176, 9112), (184, 9120),
                                  (192, 9128), (200, 9136)):
            put64(proposal, outer, u64(context, diagnostic))
        proposal[CONTEXT_AT:CONTEXT_AT + CURRENT_BYTES] = context
        info.update(
            model_pmm_attempted_steps=u64(context, 9072),
            model_pmm_accepted_steps=u64(context, 9080),
            pending_zero_obligations=u64(context, 9088),
            model_accepted_releases=u64(context, 9096),
            model_count_records=u64(proposal, 224), outcome=u64(proposal, 16),
            planned_linux_result_u64=u64(proposal, 24),
            planned_first=u64(proposal, 40), planned_count=u64(proposal, 48),
            private_context_copied=True)
        if result == 0:
            put64(proposal, 0, MAGIC)
            info["model_report_ready"] = True
        return result & MASK, bytes(proposal), stage

    def return_only(value, stage):
        for offset, number in ((16, 1), (24, value), (64, 0),
                               (104, u64(proposal, 96)), (216, 0)):
            put64(proposal, offset, number)
        return finish(0, stage)

    if u64(inner, 0) != request_model.MAGIC or u64(inner, 8) != 1:
        return finish(-5, "inner-header-refusal")
    if u64(inner, 16) == 1:
        return return_only(u64(proposal, 24), "return-only")
    first, count, generation = (u64(proposal, offset) for offset in (40, 48, 56))
    if (u64(inner, 16) != 2 or not 0 <= first < 64 or not 1 <= count <= 64 - first
            or not 1 <= generation < MASK or not 105 <= u64(proposal, 72) <= PAGE
            or not 1 <= u64(proposal, 80) <= 32 or u64(proposal, 88) > 1):
        return finish(-5, "nonempty-bounds-refusal")
    context[12288:16928] = context[4096:8736]
    put64(proposal, 64, generation + 1)
    put64(proposal, 224, 1)
    before_record = bytearray(64)
    before_count = _count(context, before_record, info, "before-count")
    proposal[COUNTS_AT:COUNTS_AT + 64] = before_record
    free_before = u64(proposal, 96)
    if before_count != free_before:
        return finish(-5, "before-count-refusal")
    number = u64(proposal, 32)
    if number == 9:
        if free_before < count:
            return return_only((-12) & MASK, "capacity-return-only")
        put64(proposal, 104, free_before - count)
        put64(proposal, 216, 1)
        for ordinal in range(count):
            code, record = _step(context, 0, 1, info, ordinal)
            offset = ROWS_AT + ordinal * ROW_STRIDE
            proposal[offset:offset + ROW_STRIDE] = record
            if code:
                return finish(code, "allocation-step-refusal")
            put64(context, 9312 + ordinal * 8, u64(record, 40))
    elif number == 11:
        put64(proposal, 216, 2)
        owned = struct.unpack("<64Q", current[8224:8736])
        releases = [owned[index] for index in range(first, first + count) if owned[index]]
        for ordinal, address in enumerate(releases):
            code, record = _step(context, 1, address, info, ordinal)
            offset = ROWS_AT + ordinal * ROW_STRIDE
            proposal[offset:offset + ROW_STRIDE] = record
            if code:
                return finish(code, "release-step-refusal")
        free_after = (free_before + len(releases)) & MASK
        if free_after < free_before or free_after > u64(context, 240):
            return finish(-5, "release-count-refusal")
        put64(proposal, 104, free_after)
    elif number == 10:
        protection = u64(inner, request_model.REQUEST_AT + 32)
        if u64(proposal, 24) not in (0, (-12) & MASK) or protection > 3:
            return finish(-5, "protection-contract-refusal")
        put64(proposal, 216, 5 if protection == 0 else 3 if protection == 1 else 4)
    else:
        return finish(-5, "operation-refusal")

    operation = u64(proposal, 216)
    context[9280:9312] = words(operation, first, count, generation)
    context[448:480] = bytes(32)
    request_bytes = 32 + (8 * count if operation == 1 else 0)
    raw, reply, staged_book = map_relation(
        context[9280:9280 + request_bytes], context[448:480], context[16384:16928])
    context[448:480], context[16384:16928] = reply, staged_book
    put64(context, 9104, raw)
    _provider(info, MAP, raw, 32, phase="transition", reply_words=list(struct.unpack("<4Q", reply)))
    if raw or reply != words(0, generation + 1, first, count):
        return finish(-5, "map-transition-refusal")

    owner_roots = (bytes(context[40960:57344]), bytes(context[12288:16928]))
    owner_code, owner_after, owner_info = owner_model.predict("domain_check", owner_roots)
    assert owner_after == owner_roots
    put64(context, 9112, owner_code)
    _provider(info, OWNER, owner_code, 64, model_stage=owner_info["stage"])
    if owner_code:
        return finish(-5, "staged-owner-refusal")
    if number == 10:
        old_owner, new_owner = current[4096:8736], context[12288:16928]
        if old_owner[:4112] != new_owner[:4112] or old_owner[4120:] != new_owner[4120:]:
            return finish(-5, "protect-owner-preservation-refusal")

    put64(proposal, 224, 2)
    after_record = bytearray(64)
    after_count = _count(context, after_record, info, "after-count")
    proposal[COUNTS_AT + 64:COUNTS_AT + 128] = after_record
    if after_count != u64(proposal, 104):
        return finish(-5, "after-count-refusal")
    selected = state_model.BANKS[u64(context, 280)]
    opposite = state_model.BANKS[1 - u64(context, 280)]
    shadow_request = (bytes(context[9280:9312]) + bytes(context[8192:8736])
                      + bytes(context[16384:16928]) + bytes(context[selected:selected + PAGE]))
    assert len(shadow_request) == 5216
    context[24576:29792] = shadow_request
    context[736:752] = bytes(16)
    raw, reply, next_table = shadow_relation(
        shadow_request, context[736:752], context[opposite:opposite + PAGE])
    context[736:752], context[opposite:opposite + PAGE] = reply, next_table
    put64(context, 9120, raw)
    put64(context, 9136, u64(reply, 8))
    _provider(info, SHADOW, raw, 32, reply_words=list(struct.unpack("<2Q", reply)))
    expected_touched = (count if number == 10 else
                        free_before - u64(proposal, 104) if number == 9
                        else u64(proposal, 104) - free_before)
    if raw or u64(reply, 0) or not u64(reply, 8) or u64(reply, 8) != expected_touched:
        return finish(-5, "shadow-refusal")

    stage_roots = (envelope[:64], bytes(context))
    code, stage_after, stage_info = state_model.predict("stage_check", stage_roots)
    assert stage_after == stage_roots
    put64(context, 9128, code)
    _provider(info, STAGE, code, 64, model_stage=stage_info["stage"])
    info["model_nested_provider_paths"].append(dict(via=STAGE, direct=list(stage_info["model_import_path"])))
    if code:
        return finish(-5, "stage-consistency-refusal")
    attempted, accepted, obligations, releases = (u64(context, off) for off in (9072, 9080, 9088, 9096))
    consistent = attempted == accepted <= 64 and u64(proposal, 224) == 2
    if number == 9:
        consistent &= attempted == obligations == count and releases == 0
    elif number == 11:
        consistent &= attempted == releases <= count and obligations == 0
        consistent &= u64(proposal, 104) == free_before + releases
    else:
        consistent &= attempted == releases == obligations == 0
        consistent &= u64(proposal, 104) == free_before
    if not consistent:
        return finish(-5, "final-resource-count-refusal")
    put64(proposal, 208, sum(frame != 0 for frame in struct.unpack("<64Q", context[16416:16928])))
    put64(proposal, 16, 2 if number == 9 else 3)
    info["private_stage_consistent"] = True
    return finish(0, "private-stage-zero-pending" if number == 9 else "private-stage-no-zero")


def _header_valid(proposal):
    return (u64(proposal, 0) == MAGIC and u64(proposal, 8) == 1
            and 1 <= u64(proposal, 16) <= 3
            and all(u64(proposal, offset) == 0 for offset in (136, 144, 152, 160, 248))
            and u64(proposal, 232) == 1 and u64(proposal, 240) == PROPOSAL_BYTES
            and u64(proposal, 112) <= 64
            and u64(proposal, 120) <= u64(proposal, 112)
            and u64(proposal, 128) <= u64(proposal, 120))


def predict(entry, bodies, lengths=None):
    """Full-u64 result and complete allocated roots; all trace attribution is model-only."""
    if entry not in SIZES:
        raise ValueError("unknown VM transition entry")
    before = tuple(bytes(body) for body in bodies)
    sizes, declared = SIZES[entry], tuple(SIZES[entry] if lengths is None else lengths)
    if (len(before) != 3 or len(declared) != 3
            or any(type(length) is not int or not 0 <= length <= MASK
                   or len(body) < max(size, length)
                   for body, size, length in zip(before, sizes, declared, strict=True))):
        raise ValueError("all modeled views require complete ordinary backing")
    info = dict(
        model_only=True, stage="shape", model_import_path=[], model_provider_results=[],
        model_nested_provider_paths=[], model_step_results=[], observed_import_calls=False,
        modeled_direct_provider_calls=0, transition_prepared=False, transition_validated=False,
        private_proposal_written=False, private_work_recomputed=False,
        recompute_attempted=False, private_context_copied=False, current_admitted=False,
        private_stage_consistent=False, model_report_ready=False,
        model_pmm_attempted_steps=0, model_pmm_accepted_steps=0, model_accepted_releases=0,
        model_count_records=0, pending_zero_obligations=0, outcome=None,
        planned_linux_result_u64=None, planned_first=None, planned_count=None,
        actual_pmm_calls=0, actual_physical_accesses=0, actual_zeroing_operations=0,
        actual_publications=0, actual_live_commits=0, actual_syscall_completions=0,
        guest_executions=0, commit_authorized=False, stage_commit_authorized=False,
        zero_obligations_are_completion=False, physical_page_ownership_qualified=False,
        actual_activation=False, intermediate_publication_observed=False,
        physical_addresses_are_data=True, whole_current_snapshot_is_atomic=False,
        failed_private_effects_are_rollback=False, full_linux_acceptance="HOLD")

    def finish(code, stage, after=before):
        info["stage"] = stage
        info["modeled_direct_provider_calls"] = len(info["model_import_path"])
        return code & MASK, after, info

    if declared != sizes:
        return finish(-22, "shape")
    envelope, current = before[0][:128], before[1][:CURRENT_BYTES]
    if entry == "prepare":
        code, proposal, stage = _prepare(envelope, current, info)
        info["transition_prepared"] = code == 0
        return finish(code, stage, (before[0], before[1], proposal + before[2][PROPOSAL_BYTES:]))
    proposal = before[2][:PROPOSAL_BYTES]
    if not _header_valid(proposal):
        return finish(-5, "invalid-proposal-header")
    if proposal[384:512] != envelope or proposal[512:123392] != current:
        return finish(-11, "stale-input-snapshot")
    info["recompute_attempted"] = True
    code, work, stage = _prepare(envelope, current, info)
    info["private_work_recomputed"] = True
    after = (before[0], before[1], proposal + work + before[2][BUNDLE_BYTES:])
    if code:
        return finish(code, "recompute-" + stage, after)
    if proposal != work:
        return finish(-5, "recomputed-proposal-mismatch", after)
    info["transition_validated"] = True
    return finish(0, "validated", after)
