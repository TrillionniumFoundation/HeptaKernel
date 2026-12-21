#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-buffer model for the shared configuration table plan."""
from __future__ import annotations
import struct

BASE = 0x400000
SPAN = 0x200000
PAGE = 0x1000
CEILING = 0x5DE000
NX = 1 << 63
U64 = (1 << 64) - 1
SIZES = (64, 4096, 128)
CAPACITIES = tuple(n + 1 for n in SIZES)
GUARD = 64
BACKING_SIZES = tuple(n + 2 * GUARD for n in CAPACITIES)
NAMES = ("request", "table", "receipt")
EXPORTS = {
    "prepare": "native_default_task_kernel_config_plan",
    "check": "native_default_task_kernel_config_plan_check",
}
REQUEST_MAGIC = int.from_bytes(b"HKCTQ001", "little")
RECEIPT_MAGIC = int.from_bytes(b"HKCTP001", "little")


def integer(value, low=0, high=U64):
    assert type(value) is int and low <= value <= high
    return value


def pack(words):
    return struct.pack("<" + "Q" * len(words), *words)


def request(config=0x5DC000, table=0x5DD000, end=CEILING):
    return pack((REQUEST_MAGIC, 1, BASE, SPAN, config, table, end, 0))


def valid(raw):
    if type(raw) is not bytes or len(raw) != SIZES[0]:
        return False
    magic, version, base, span, config, table, end, reserved = struct.unpack("<8Q", raw)
    return (
        (magic, version, base, span, reserved) == (REQUEST_MAGIC, 1, BASE, SPAN, 0)
        and all(value % PAGE == 0 for value in (config, table, end))
        and config != table
        and BASE <= config and config + PAGE <= end
        and BASE <= table and table + PAGE <= end
        and BASE < end <= CEILING
    )


def planned(raw):
    assert valid(raw)
    _, _, _, _, config, table, end, _ = struct.unpack("<8Q", raw)
    leaves = [address | NX | (1 if address == config else 3)
              for address in range(BASE, BASE + SPAN, PAGE)]
    receipt = (
        RECEIPT_MAGIC, 1, 128, PAGE, config, table, end,
        table | NX | 3, BASE, SPAN, (config - BASE) // PAGE,
        config | NX | 1, NX | 3, 512, CEILING, 0,
    )
    assert len(leaves) == 512 and len(receipt) == 16
    return pack(leaves), pack(receipt)


def backing(roots):
    assert len(roots) == 3
    result = []
    for index, (raw, size) in enumerate(zip(roots, SIZES, strict=True)):
        assert type(raw) is bytes and len(raw) == size
        prefix = bytes(((index + 1) * 41 + offset * 17) & 255 for offset in range(GUARD))
        suffix = bytes(((index + 1) * 29 + offset * 23) & 255 for offset in range(GUARD))
        result.append(prefix + raw + bytes((0xD1 + index,)) + suffix)
    return tuple(result)


def roots_of(full):
    assert len(full) == 3
    for raw, length in zip(full, BACKING_SIZES, strict=True):
        assert type(raw) is bytes and len(raw) == length
    return tuple(raw[GUARD:GUARD + n] for raw, n in zip(full, SIZES, strict=True))


def patch(full, patches):
    answer = list(full)
    for root, offset, data in patches:
        integer(root, 0, 2)
        integer(offset, 0, SIZES[root])
        assert type(data) is bytes and offset + len(data) <= SIZES[root]
        start = GUARD + offset
        answer[root] = answer[root][:start] + data + answer[root][start + len(data):]
    return tuple(answer)


def model(operation, lengths, before):
    assert operation in EXPORTS
    assert type(lengths) is tuple and len(lengths) == 3
    for length, capacity in zip(lengths, CAPACITIES, strict=True):
        integer(length, 0, capacity)
    roots = roots_of(before)
    if lengths != SIZES or not valid(roots[0]):
        return (-22) & U64, before
    table, receipt = planned(roots[0])
    if operation == "check":
        return (0 if roots[1:] == (table, receipt) else (-5) & U64), before
    if any(roots[1]) or any(roots[2]):
        return (-16) & U64, before
    return 0, patch(before, ((1, 0, table), (2, 0, receipt)))


def step(name, operation, lengths=SIZES, patches=()):
    return dict(name=name, operation=operation, lengths=tuple(lengths), patches=tuple(patches))


def group(name, category, raw, table, receipt, steps):
    return dict(name=name, category=category,
                initial=backing((raw, table, receipt)), steps=tuple(steps))


def cases():
    """Deterministic inputs, including uninterrupted calls in one allocation."""
    blank_table, blank_receipt = bytes(4096), bytes(128)
    for index in range((CEILING - BASE) // PAGE):
        config = BASE + index * PAGE
        table = CEILING - PAGE if config != CEILING - PAGE else BASE
        raw = request(config, table)
        yield group(
            f"placement-{index:03d}", "all-configuration-placements", raw,
            blank_table, blank_receipt,
            (step("prepare", "prepare"), step("check", "check"),
             step("occupied-repeat", "prepare"), step("unchanged-check", "check")),
        )
    for label, config, table, end in (
        ("minimum", BASE, BASE + PAGE, BASE + 2 * PAGE),
        ("minimum-reversed", BASE + PAGE, BASE, BASE + 2 * PAGE),
        ("tight-end", 0x500000, 0x501000, 0x502000),
        ("one-before-ceiling", 0x5DB000, 0x5DC000, 0x5DD000),
    ):
        raw = request(config, table, end)
        yield group("end-" + label, "resident-end-boundaries", raw,
                    blank_table, blank_receipt,
                    (step("prepare", "prepare"), step("check", "check")))
    raw = request()
    table, receipt = planned(raw)
    for root, normal in enumerate(SIZES):
        for length in (0, 1, normal - 1, normal + 1):
            lengths = list(SIZES)
            lengths[root] = length
            yield group(
                f"shape-{root}-{length}", "invalid-shapes", raw, table, receipt,
                (step("prepare", "prepare", lengths), step("check", "check", lengths)),
            )
    seen = set()
    for word in range(8):
        for bit in range(64):
            changed = bytearray(raw)
            changed[word * 8 + bit // 8] ^= 1 << (bit % 8)
            changed = bytes(changed)
            if valid(changed):
                continue
            assert changed not in seen
            seen.add(changed)
            yield group(
                f"request-word-{word}-bit-{bit}", "invalid-request-bits", changed,
                table if bit & 1 else blank_table,
                receipt if bit & 1 else blank_receipt,
                (step("prepare", "prepare"), step("check", "check")),
            )
    original_words = list(struct.unpack("<8Q", raw))
    replacements = (
        (4, BASE - PAGE), (5, BASE - PAGE), (6, BASE),
        (6, BASE + PAGE), (6, CEILING + PAGE), (6, U64),
        (4, CEILING), (5, CEILING),
        (4, original_words[5]), (5, original_words[4]),
        (4, U64), (5, U64),
    )
    for number, (word, value) in enumerate(replacements):
        words = list(original_words)
        words[word] = value
        changed = pack(words)
        assert not valid(changed)
        if changed in seen:
            continue
        seen.add(changed)
        yield group(
            f"request-edge-{number}", "invalid-request-ranges", changed,
            table, receipt, (step("prepare", "prepare"), step("check", "check")),
        )
    for root in (1, 2):
        for position in range(SIZES[root]):
            outputs = [blank_table, blank_receipt]
            body = bytearray(outputs[root - 1])
            body[position] = 1 + position % 255
            outputs[root - 1] = bytes(body)
            yield group(
                f"nonempty-{root}-{position:04d}", "nonempty-every-output-byte",
                raw, outputs[0], outputs[1], (step("prepare", "prepare"),),
            )
    for index in range(512):
        altered = bytearray(table)
        altered[index * 8] ^= 0x20
        yield group(
            f"leaf-{index:03d}", "every-leaf-mismatch", raw, bytes(altered), receipt,
            (step("check", "check"),),
        )
    for index in range(16):
        altered = bytearray(receipt)
        altered[index * 8 + index % 8] ^= 1 << ((index // 8) % 8)
        yield group(
            f"receipt-{index:02d}", "every-receipt-word-mismatch", raw,
            table, bytes(altered), (step("check", "check"),),
        )
    config_index = (0x5DC000 - BASE) // PAGE
    for leaf in (0, config_index, 511):
        for bit in (0, 1, 2, 5, 6, 7, 12, 51, 63):
            altered = bytearray(table)
            altered[leaf * 8 + bit // 8] ^= 1 << (bit % 8)
            yield group(
                f"leaf-bit-{leaf}-{bit}", "permission-and-address-mismatch",
                raw, bytes(altered), receipt, (step("check", "check"),),
            )
    yield group("blank-check", "empty-check", raw, blank_table, blank_receipt,
                (step("check", "check"),))
    flipped = bytes((table[config_index * 8] ^ 2,))
    yield group(
        "same-allocation-life", "same-allocation-lifecycle", raw,
        blank_table, blank_receipt,
        (
            step("prepare", "prepare"), step("initial-check", "check"),
            step("corrupt-config-rw", "check", patches=((1, config_index * 8, flipped),)),
            step("restore-config-rw", "check",
                 patches=((1, config_index * 8, table[config_index * 8:config_index * 8 + 1]),)),
            step("clear-receipt-magic", "check", patches=((2, 0, bytes(8)),)),
            step("restore-receipt-magic", "check", patches=((2, 0, receipt[:8]),)),
            step("repeat-occupied", "prepare"),
            step("reset-output-prepare", "prepare",
                 patches=((1, 0, blank_table), (2, 0, blank_receipt))),
            step("final-check", "check"),
        ),
    )


def row_expectation(sequence, item, call, before, pointers):
    result, after = model(call["operation"], call["lengths"], before)
    return dict(
        sequence=sequence, group=item["name"], category=item["category"],
        case=call["name"], operation=call["operation"], lengths=list(call["lengths"]),
        pointers=list(pointers), result_u64=result,
        before=[raw.hex() for raw in before], after=[raw.hex() for raw in after],
    ), after


def exact(left, right):
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return left.keys() == right.keys() and all(exact(left[key], right[key]) for key in left)
    if isinstance(left, (tuple, list)):
        return len(left) == len(right) and all(exact(a, b) for a, b in zip(left, right, strict=True))
    return left == right


def validate_row(row, wanted):
    assert type(row) is dict and row.keys() == wanted.keys()
    integer(row["sequence"])
    integer(row["result_u64"])
    for key in ("lengths", "pointers"):
        assert type(row[key]) is list and len(row[key]) == 3
        for value in row[key]:
            integer(value)
    assert exact(row, wanted), (row.get("sequence"), row.get("group"), row.get("case"))
    return row
