# SPDX-License-Identifier: GPL-2.0-only
"""Finite source-only corpus for the pinned LP64 cpumask_next_wrap profiles.

Importing this module builds no corpus and runs no candidate or original code.
The independent model follows original unsigned-long *word* reads, including
FIND_FIRST_BIT's nonzero-word clamp.  Its trace is a semantic model trace, never
an observation of a compiler, executable, memory bus, or actual C call.

A row's mask_hex is exactly the original 8/16-byte struct.  suffix_hex belongs
to the complete declared HIA owner, but cannot extend the original C array.
c_defined means this row is both admitted by the HIA shape contract and safe
for an original C call.  Shape refusals also skip C even if a separately
constructed complete C object could have been called with the same cursor.
"""
from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCHEMA = "heptakernel.native-linux-cpumask-next-wrap-cases.v1"
CATALOG_VERSION = 1
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
U64 = (1 << 64) - 1
U32 = (1 << 32) - 1
INT_MIN = -(1 << 31)
INT_MAX = (1 << 31) - 1
MAX_VIEW = (1 << 63) - 1
BAD_VIEW = U64 - 255
C_INT_OVERFLOW = U64 - 256
MASK_EXHAUSTED = U64 - 257
CONFIGS = (64, 65)
VARIANTS = ("correct", "no_wrap", "include_cursor", "wrap_logical_limit",
            "narrow_cursor_domain", "upper_result")
ENTRIES = {
    64: "native_linux_cpumask_next_wrap_nr64_v1",
    65: "native_linux_cpumask_next_wrap_nr65_v1",
}
RANDOM_SEED = 0xC0A5A65F17A947D3
RANDOM_ROWS_PER_PROFILE = 64
MAX_CATALOG_ROWS = 4096
CASE_KEYS = frozenset((
    "id", "capacity", "mask_hex", "suffix_hex", "raw_n", "captured_length",
    "c_defined", "expected_u64", "reason", "tags",
))
STREAM_KEYS = frozenset(("stream_id", "stream_index", "stream_side"))


def require(value, message):
    if not value:
        raise ValueError(message)


def integer(value, low, high, name):
    require(type(value) is int and low <= value <= high,
            name + " must be an exact integer in the declared domain")
    return value


def physical_bytes(capacity):
    require(type(capacity) is int and capacity in CONFIGS, "Unknown capacity")
    return ((capacity + 63) // 64) * 8


def hex_bytes(text, name):
    require(type(text) is str, name + " must be a canonical hexadecimal string")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise ValueError(name + " is not hexadecimal") from exc
    require(raw.hex() == text, name + " must be lowercase without whitespace")
    return raw


def normalized_cursor(raw_n):
    raw_n = integer(raw_n, 0, U64, "raw_n")
    low = raw_n & U32
    return low - (1 << 32) if low & (1 << 31) else low


def raw_for_signed(n, high=0):
    integer(n, INT_MIN, INT_MAX, "signed cursor")
    integer(high, 0, U32, "high32")
    return (high << 32) | (n & U32)


def mask_for_bits(capacity, bits):
    extent = physical_bytes(capacity)
    raw = bytearray(extent)
    seen = set()
    for bit in bits:
        integer(bit, 0, extent * 8 - 1, "physical bit")
        require(bit not in seen, "Repeated physical bit")
        seen.add(bit)
        raw[bit // 8] |= 1 << (bit % 8)
    return raw.hex()


def _inputs(row, raw_n_override):
    require(type(row) is dict, "Case must be a plain dictionary")
    capacity = row["capacity"]
    extent = physical_bytes(capacity)
    mask = hex_bytes(row["mask_hex"], "mask_hex")
    require(len(mask) == extent, "mask_hex must be exactly the original struct")
    suffix = hex_bytes(row.get("suffix_hex", ""), "suffix_hex")
    captured = integer(row["captured_length"], 0, U64, "captured_length")
    recorded_raw = integer(row["raw_n"], 0, U64, "recorded raw_n")
    raw_n = recorded_raw if raw_n_override is None else raw_n_override
    raw_n = integer(raw_n, 0, U64, "raw_n")
    if extent <= captured <= MAX_VIEW:
        require(captured <= len(mask) + len(suffix),
                "An admitted row must retain its complete declared owner")
    return capacity, extent, mask, suffix, captured, raw_n


def _first_set(word):
    require(type(word) is int and 0 < word <= U64, "ffs requires a nonzero word")
    return (word & -word).bit_length() - 1


def classification(row, raw_n_override=None):
    """Classify C eligibility and expected u64 without invoking any target.

    For a stream, raw_n_override must be a previously observed full return,
    provided by the caller.  This function never supplies a next stream state.
    """
    capacity, extent, mask, _suffix, captured, raw_n = _inputs(row, raw_n_override)
    trace = []
    signed_n = None
    offset = None
    first_result = None

    def result(value, defined, reason, blocked_word=None):
        return {
            "c_defined": defined,
            "expected_u64": value,
            "reason": reason,
            "raw_n": raw_n,
            "normalized_n": signed_n,
            "offset_u64": offset,
            "first_result_u64": first_result,
            "semantic_word_reads": list(trace),
            "blocked_word_index": blocked_word,
        }

    # The HIA admission order is significant even for an INT_MAX cursor.
    if captured < extent or captured > MAX_VIEW:
        return result(BAD_VIEW, False, "bad_view")
    signed_n = normalized_cursor(raw_n)
    if signed_n == INT_MAX:
        return result(C_INT_OVERFLOW, False, "c_int_overflow")
    offset = (signed_n + 1) & U64
    words = tuple(int.from_bytes(mask[i:i + 8], "little")
                  for i in range(0, extent, 8))

    def read_word(index, phase):
        # This check refuses a prospective *original* out-of-array word read.
        # The HIA owner's suffix is deliberately absent from words.
        if index >= len(words):
            return None
        value = words[index]
        trace.append({"phase": phase, "word_index": index, "value_u64": value})
        return value

    # Original find_next_bit / FIND_NEXT_BIT.  The 64-bit constant fast path
    # has the same single word access and result on this fixed LP64 profile.
    first_result = capacity
    if offset < capacity:
        index = offset // 64
        word = read_word(index, "first")
        require(word is not None, "First scan escaped its fixed original struct")
        temporary = word & ((U64 << (offset & 63)) & U64)
        while temporary == 0:
            if (index + 1) * 64 >= capacity:
                break
            index += 1
            word = read_word(index, "first")
            require(word is not None, "First scan escaped its fixed original struct")
            temporary = word
        if temporary:
            first_result = min(index * 64 + _first_set(temporary), capacity)
    if first_result < capacity:
        return result(first_result, True, "found_first")
    if offset == 0:
        return result(first_result, True, "empty_from_zero")

    # Original FIND_FIRST_BIT(addr[idx], /* nop */, offset), including its
    # nonzero-word early stop followed by min(first_bit, offset).
    index = 0
    while index * 64 < offset:
        word = read_word(index, "wrap")
        if word is None:
            return result(MASK_EXHAUSTED, False,
                          "original_physical_mask_exhausted", index)
        if word:
            bit = min(index * 64 + _first_set(word), offset)
            if bit < offset:
                return result(bit, True, "found_wrap")
            return result(capacity, True, "empty_after_wrap")
        index += 1
    return result(capacity, True, "empty_after_wrap")


def model(row, raw_n_override=None):
    return classification(row, raw_n_override)["expected_u64"]


def c_admissible(row, raw_n_override=None):
    return classification(row, raw_n_override)["c_defined"]


def make_case(case_id, capacity, mask_hex, raw_n, captured_length=None,
              suffix_hex="", tags=()):
    require(type(case_id) is str and case_id and case_id.isascii(),
            "Case ID must be a nonempty ASCII string")
    require(type(tags) in (list, tuple)
            and all(type(t) is str and t for t in tags)
            and len(set(tags)) == len(tags), "Invalid case tags")
    if captured_length is None:
        captured_length = physical_bytes(capacity) + len(hex_bytes(suffix_hex, "suffix_hex"))
    row = {
        "id": case_id, "capacity": capacity, "mask_hex": mask_hex,
        "suffix_hex": suffix_hex, "raw_n": raw_n,
        "captured_length": captured_length, "tags": list(tags),
    }
    observed = classification(row)
    row.update({key: observed[key] for key in ("c_defined", "expected_u64", "reason")})
    return row


def validate_case(row):
    require(type(row) is dict and set(row) in (CASE_KEYS, CASE_KEYS | STREAM_KEYS),
            "Unexpected or missing case fields")
    require(type(row["id"]) is str and row["id"] and row["id"].isascii(),
            "Invalid case ID")
    require(type(row["tags"]) is list
            and all(type(t) is str and t for t in row["tags"])
            and len(set(row["tags"])) == len(row["tags"]), "Invalid tags")
    require(type(row["c_defined"]) is bool, "c_defined must be a Boolean")
    integer(row["expected_u64"], 0, U64, "expected_u64")
    require(type(row["reason"]) is str, "reason must be text")
    check = classification(row)
    for key in ("c_defined", "expected_u64", "reason"):
        require(type(row[key]) is type(check[key]) and row[key] == check[key],
                "Case classification differs: " + key)
    if STREAM_KEYS <= set(row):
        require(type(row["stream_id"]) is str and row["stream_id"], "Invalid stream ID")
        integer(row["stream_index"], 0, 255, "stream_index")
        require(row["stream_side"] in ("hia", "c"), "Invalid stream side")
    return row


def variants():
    return VARIANTS


def source_paths():
    return [ROOT / "tests/linux_cpumask_next_wrap_v1_cases.py",
            ROOT / "tests/test_linux_cpumask_next_wrap_v1_cases.py"]


def control_witnesses():
    """Source descriptions only; each wrong value still needs a real target call."""
    specifications = (
        ("no_wrap", 64, (0,), raw_for_signed(0), 64,
         "A required fallback finds bit zero."),
        ("include_cursor", 64, (7, 19), raw_for_signed(7, 0x12345678), 7,
         "Search begins after n, not at n."),
        ("wrap_logical_limit", 65, (70,), raw_for_signed(70), 65,
         "Original offset 71 includes a defined physical padding bit."),
        ("narrow_cursor_domain", 64, (63,), raw_for_signed(-2, U32), MASK_EXHAUSTED,
         "Negative n other than -1 still has a defined physical early hit."),
        ("upper_result", 64, (5,), raw_for_signed(0), (1 << 32) + 5,
         "The observed HIA result must retain all returned u64 bits."),
    )
    result = {}
    for variant, capacity, bits, raw_n, wrong, explanation in specifications:
        row = make_case("control-" + variant, capacity,
                        mask_for_bits(capacity, bits), raw_n,
                        tags=("control", variant))
        result[variant] = {
            "case": row,
            "wrong_expected_u64": wrong,
            "explanation": explanation,
            "requires_actual_incorrect_target_observation": True,
        }
    return result


def _unique(values):
    return list(dict.fromkeys(values))


def _boundary_cursors(capacity):
    physical = physical_bytes(capacity) * 8
    return _unique((
        INT_MIN, INT_MIN + 1, -3, -2, -1, 0, 1,
        capacity - 2, capacity - 1, capacity, capacity + 1,
        62, 63, 64, 65, 66, 126, 127, 128, 129,
        physical - 2, physical - 1, physical, physical + 1,
        INT_MAX - 1, INT_MAX,
    ))


def _next_random(state):
    # Fixed noncryptographic 64-bit recurrence, independent of Python random.
    return (state * 6364136223846793005 + 1442695040888963407) & U64


def cases():
    """Return a fresh deterministic finite corpus; no global generated cache."""
    rows = []
    for capacity in CONFIGS:
        extent = physical_bytes(capacity)
        physical = extent * 8

        # Every bit of each original physical array appears as a singleton.
        # The cursor at physical-1 also makes every NR65 padding bit observable.
        for bit in range(physical):
            cursors = _unique((
                -1, bit - 1, bit, capacity - 1, physical - 1,
                physical, -2, INT_MIN, INT_MAX,
            ))
            for cursor_index, n in enumerate(cursors):
                rows.append(make_case(
                    "n%d-singleton-%03d-c%02d" % (capacity, bit, cursor_index),
                    capacity, mask_for_bits(capacity, (bit,)), raw_for_signed(n),
                    tags=("singleton", "physical-%03d" % bit),
                ))

        patterns = (
            ("zero", bytes(extent).hex()),
            ("ones", (b"\xff" * extent).hex()),
            ("alternating-low", (b"\x55" * extent).hex()),
            ("alternating-high", (b"\xaa" * extent).hex()),
            ("endpoints", mask_for_bits(capacity, (0, physical - 1))),
        )
        for label, mask in patterns:
            for cursor_index, n in enumerate(_boundary_cursors(capacity)):
                rows.append(make_case(
                    "n%d-boundary-%s-c%02d" % (capacity, label, cursor_index),
                    capacity, mask, raw_for_signed(n),
                    tags=("boundary", label),
                ))

        # Same low32 is exercised with the complete raw high32 carriers.
        alias_lows = (-1, -2, INT_MIN, INT_MAX, INT_MAX - 1,
                      0, 1, 63, 64, 65, 127, 128)
        alias_highs = (0, 1, 0x12345678, 0x80000000, U32)
        alias_masks = (
            ("zero", bytes(extent).hex()),
            ("first", mask_for_bits(capacity, (0,))),
            ("last-physical", mask_for_bits(capacity, (physical - 1,))),
        )
        for label, mask in alias_masks:
            for low_index, n in enumerate(alias_lows):
                for high_index, high in enumerate(alias_highs):
                    rows.append(make_case(
                        "n%d-alias-%s-l%02d-h%02d" % (
                            capacity, label, low_index, high_index),
                        capacity, mask, raw_for_signed(n, high),
                        tags=("high32-alias", label),
                    ))

        state = RANDOM_SEED ^ capacity
        cursor_choices = _boundary_cursors(capacity)
        for index in range(RANDOM_ROWS_PER_PROFILE):
            word_values = []
            for _ in range(extent // 8):
                state = _next_random(state)
                word_values.append(state)
            if index % 16 == 0:
                word_values = [0] * len(word_values)
            elif index % 16 == 1:
                word_values = [U64] * len(word_values)
            mask = b"".join(word.to_bytes(8, "little") for word in word_values).hex()
            state = _next_random(state)
            low_n = cursor_choices[index % len(cursor_choices)]
            raw_n = raw_for_signed(low_n, (state >> 32) & U32)
            if index % 4 == 3:
                # Arbitrary full-width low32, retaining all raw high bits.
                state = _next_random(state)
                raw_n = state
            rows.append(make_case(
                "n%d-random-%03d" % (capacity, index), capacity, mask, raw_n,
                tags=("deterministic-random",),
            ))

        # Backing mask bytes remain complete even when the declared view is
        # intentionally invalid.  These are HIA-only admission observations.
        for length_index, captured in enumerate((0, 1, extent - 1, MAX_VIEW + 1, U64)):
            for cursor_index, n in enumerate((-1, 0, INT_MAX, -2)):
                rows.append(make_case(
                    "n%d-shape-l%02d-c%02d" % (capacity, length_index, cursor_index),
                    capacity, mask_for_bits(capacity, (0, physical - 1)),
                    raw_for_signed(n, 0xFEDCBA98), captured_length=captured,
                    tags=("shape-refusal", "no-C"),
                ))

        suffix = "0100000000000000a5c37e"
        rows.append(make_case(
            "n%d-suffix-cannot-extend-empty-array" % capacity,
            capacity, bytes(extent).hex(), raw_for_signed(physical),
            suffix_hex=suffix, tags=("complete-owner", "physical-exhaustion", "no-C"),
        ))
        rows.append(make_case(
            "n%d-suffix-preserves-physical-early-hit" % capacity,
            capacity, mask_for_bits(capacity, (physical - 1,)),
            raw_for_signed(-2, U32), suffix_hex=suffix,
            tags=("complete-owner", "negative-early-hit"),
        ))
        rows.append(make_case(
            "n%d-suffix-partial-declared-view" % capacity,
            capacity, mask_for_bits(capacity, (0,)), raw_for_signed(-1),
            captured_length=extent + 4, suffix_hex=suffix,
            tags=("complete-owner", "suffix-outside-view"),
        ))

    rows.extend(item["case"] for item in control_witnesses().values())
    require(len(rows) <= MAX_CATALOG_ROWS, "Finite corpus ceiling exceeded")
    identifiers = [row["id"] for row in rows]
    require(len(identifiers) == len(set(identifiers)), "Duplicate case ID")
    return rows


STREAM_SEED_KEYS = frozenset((
    "id", "capacity", "mask_hex", "suffix_hex", "initial_raw_n",
    "steps", "carry_policy",
))
CARRY_KEYS = frozenset(("stream_id", "step_index", "side", "actual_return_u64"))


def stream_seeds():
    """Initial fixtures only: no expected-return sequence or synthetic carry."""
    specifications = (
        ("n64-single", 64, (0,), raw_for_signed(-1, U32), 12),
        ("n64-sparse", 64, (0, 1, 31, 63), raw_for_signed(31, 0x12345678), 20),
        ("n64-int-min", 64, (5, 32, 63), raw_for_signed(INT_MIN, 0x80000000), 16),
        ("n65-logical", 65, (0, 32, 64), raw_for_signed(-1, U32), 20),
        ("n65-tail65", 65, (65, 95, 127), raw_for_signed(127), 12),
        ("n65-tail127", 65, (127,), raw_for_signed(127, U32), 12),
        ("n65-negative-tail", 65, (70,), raw_for_signed(-2, U32), 12),
        ("n65-mixed", 65, (1, 64, 65, 95, 127), raw_for_signed(126), 20),
    )
    result = []
    for label, capacity, bits, initial, steps in specifications:
        result.append({
            "id": "actual-carry-" + label,
            "capacity": capacity,
            "mask_hex": mask_for_bits(capacity, bits),
            "suffix_hex": "3ca55a7e",
            "initial_raw_n": initial,
            "steps": steps,
            "carry_policy": "separate-actual-HIA-and-C-return-u64",
        })
    return result


def _validate_seed(seed):
    require(type(seed) is dict and set(seed) == STREAM_SEED_KEYS,
            "Unexpected stream seed fields")
    require(type(seed["id"]) is str and seed["id"] and seed["id"].isascii(),
            "Invalid stream ID")
    extent = physical_bytes(seed["capacity"])
    require(len(hex_bytes(seed["mask_hex"], "mask_hex")) == extent,
            "Stream mask must be exactly the original struct")
    hex_bytes(seed["suffix_hex"], "suffix_hex")
    integer(seed["initial_raw_n"], 0, U64, "initial_raw_n")
    integer(seed["steps"], 1, 255, "steps")
    require(seed["carry_policy"] == "separate-actual-HIA-and-C-return-u64",
            "Unsupported carry policy")


def carry_record(seed, step_index, actual_return_u64, side):
    """Label a caller-supplied observation; this is not proof it was executed."""
    _validate_seed(seed)
    integer(step_index, 0, seed["steps"] - 1, "step_index")
    require(type(side) is str and side in ("hia", "c"), "Unknown carry side")
    integer(actual_return_u64, 0, U64, "actual_return_u64")
    if side == "c":
        require(actual_return_u64 <= U32, "Original C unsigned int return is wider than 32 bits")
    return {
        "stream_id": seed["id"], "step_index": step_index, "side": side,
        "actual_return_u64": actual_return_u64,
    }


def materialize_stream_step(seed, step_index, *, side, previous=None):
    """Make one row from its own side's actual preceding return.

    Step zero uses only initial_raw_n.  Later steps require an explicit carry
    record for this stream, side, and immediately preceding step.  No model
    result is inserted as carry and no full HIA return is masked.
    """
    _validate_seed(seed)
    integer(step_index, 0, seed["steps"] - 1, "step_index")
    require(type(side) is str and side in ("hia", "c"), "Unknown stream side")
    if step_index == 0:
        require(previous is None, "Step zero cannot adopt previous state")
        raw_n = seed["initial_raw_n"]
    else:
        require(type(previous) is dict and set(previous) == CARRY_KEYS,
                "Later step requires a complete actual carry record")
        require(type(previous["stream_id"]) is str and type(previous["side"]) is str,
                "Carry stream and side must be exact strings")
        require(previous["stream_id"] == seed["id"] and previous["side"] == side,
                "Carry belongs to another stream or side")
        integer(previous["step_index"], 0, seed["steps"] - 1, "previous step")
        require(previous["step_index"] == step_index - 1, "Carry is not the preceding step")
        checked = carry_record(seed, previous["step_index"],
                               previous["actual_return_u64"], side)
        require(previous == checked, "Carry record differs from its canonical form")
        raw_n = previous["actual_return_u64"]
    row = make_case(
        "%s-%s-step%03d" % (seed["id"], side, step_index), seed["capacity"],
        seed["mask_hex"], raw_n, suffix_hex=seed["suffix_hex"], tags=("actual-carry",),
    )
    row.update(stream_id=seed["id"], stream_index=step_index, stream_side=side)
    return row


def catalog_document():
    """Canonical source-derived data, explicitly not native qualification."""
    rows = cases()
    return {
        "schema": SCHEMA, "catalog_version": CATALOG_VERSION,
        "linux_commit": LINUX_COMMIT, "case_count": len(rows),
        "case_ceiling": MAX_CATALOG_ROWS, "cases": rows,
        "control_witnesses": control_witnesses(), "stream_seeds": stream_seeds(),
        "model_trace_is_actual_observation": False,
        "model_outputs_may_supply_stream_carry": False,
        "native_calls": 0, "compiler_calls": 0,
        "default_runtime_integrated": False, "full_linux_acceptance": "HOLD",
    }


def catalog_json():
    return (json.dumps(catalog_document(), sort_keys=True, separators=(",", ":"))
            + "\n").encode("utf-8")
