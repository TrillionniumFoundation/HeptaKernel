#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Independent complete-integer and locked literal expectations for in-place shifts."""
from __future__ import annotations

import re
from pathlib import Path

import linux_bitmap_shift_v1_cases as original
import linux_bitmap_shift_v1_reference as reference
import linux_bitmap_shift_v1_native_cases as saved_original

ROOT = Path(__file__).resolve().parents[1]
ENTRIES = tuple(name.replace("_shift_", "_shift_inplace_") for name in original.ENTRIES)
PROFILES = {name: reference.ENTRIES[name.replace("_shift_inplace_", "_shift_")] for name in ENTRIES}
U64 = (1 << 64) - 1
EINVAL = reference.EINVAL
PREFIX, SUFFIX = 32, 32
ORDINARY_CALLS = (6752 + 128) * 8
canonical = saved_original.canonical
parse_record = saved_original.parse_record


def expected(entry, initial, shift, count):
    """Use the independent whole-integer model with the same original snapshot twice."""
    return reference.expected(entry.replace("_shift_inplace_", "_shift_"),
                              initial, initial, shift, count)


def observation(index, group, label, entry, initial, shift, count, alignment, *, oracle=False):
    result = expected(entry, initial, shift, count)
    before = b"\xc7" * (PREFIX + alignment) + initial + b"\x59" * SUFFIX
    after = b"\xc7" * (PREFIX + alignment) + result["output"] + b"\x59" * SUFFIX
    record = dict(index=index, group=group, case=label, entry=entry, alignment=alignment,
                  length=len(initial), raw_shift=shift, raw_nbits=count,
                  required_bytes=result["required_bytes"], return_u64=result["return"],
                  root_before=before.hex(), root_after=after.hex())
    if oracle:
        record.update(oracle_return_u64=result["return"], oracle_root_before=before.hex(),
                      oracle_root_after=after.hex())
    return record


def projected_cases():
    rows = list(original.selected_cases())
    if len(rows) != 6752:
        raise ValueError("Original 6752-case input catalog changed")
    for row in rows:
        source, _, shift, count = row["arguments"]
        entry = row["entry"].replace("_shift_", "_shift_inplace_")
        yield "projected-corpus", row["label"], entry, source, shift, count
    literals = list(saved_original.literal_cases())
    if len(literals) != 128:
        raise ValueError("Original independent literal catalog changed")
    for row in literals:
        source, initial, shift, count = row["arguments"]
        entry = row["entry"].replace("_shift_", "_shift_inplace_")
        old = reference.expected(row["entry"], source, initial, shift, count)
        projected = expected(entry, source, shift, count)
        prefix = old["required_bytes"]
        literal_output = source if prefix is None else old["output"][:prefix] + source[prefix:]
        if projected != {"return": old["return"], "output": literal_output, "required_bytes": prefix}:
            raise ValueError("Projected literal prefix differs")
        yield "projected-literal", row["label"], entry, source, shift, count


def expected_records():
    index = 0
    for group, label, entry, initial, shift, count in projected_cases():
        for alignment in range(8):
            yield observation(index, group, label, entry, initial, shift, count, alignment, oracle=True)
            index += 1
    if index != ORDINARY_CALLS:
        raise ValueError("Incomplete projected catalog")


def noaccess_records():
    index = 0
    for entry, (_, width) in PROFILES.items():
        tests = (
            ("empty", 0, 0, 0, 0),
            ("empty-high", 0, U64, 1 << 32, 0),
            ("empty-all-high", 16, U64, 0xffffffff00000000, 0),
            ("cap-first-empty", 4097, 0, 0, EINVAL),
            ("usize-cap", U64, 0, 0, EINVAL),
            ("zero-extent", 0, 0, 1, EINVAL),
            ("short-full-word", width // 8 - 1, 0, width, EINVAL),
            ("count-cap", 4096, 0, 32769, EINVAL),
            ("offset-past-extent", width // 8, 2 * width, 1, EINVAL),
            ("maximum-shift", width // 8, U64, 1, EINVAL),
        )
        for label, length, shift, count, result in tests:
            for alignment in range(8):
                yield dict(index=index, group="protected-noaccess", case=label, entry=entry,
                           alignment=alignment, length=length, raw_shift=shift, raw_nbits=count,
                           return_u64=result, protection="PROT_NONE", observed_bytes=0)
                index += 1


def guard_records(page):
    if type(page) is not int or page < 4096 or page % 4096:
        raise ValueError("Unexpected host page size")
    index = 0
    for entry, (_, width) in PROFILES.items():
        for count in (1, width + 1, 1025, 32768):
            extent = ((count + width - 1) // width) * (width // 8)
            length = min(extent + 3, 4096)
            for shift in (0, 1, 7, width - 1, width, extent * 8 - 1,
                          extent * 8, extent * 8 + width - 1):
                for side, offset in (("front", 0), ("back", page - length)):
                    initial = original.patterned(length, 0x83)
                    result = expected(entry, initial, shift, count)
                    before = b"\xab" * offset + initial + b"\x4e" * (page - offset - length)
                    after = before[:offset] + result["output"] + before[offset + length:]
                    yield dict(index=index, group="protected-guard", case=f"{count}/{shift}/{side}",
                               entry=entry, length=length, raw_shift=shift, raw_nbits=count,
                               page_offset=offset, page_bytes=page, required_bytes=result["required_bytes"],
                               return_u64=result["return"], root_before=before.hex(), root_after=after.hex(),
                               protection="PROT_NONE/RW/PROT_NONE")
                    index += 1


def protected_records(page):
    yield from noaccess_records()
    yield from guard_records(page)


CONTROL_NAMES = ("destructive-left-forward", "destructive-right-backward", "unmasked-right-tail",
                 "full-width-carriers", "write-before-admission")


def aliased_legacy_function(old_entry):
    """Compile the old disjoint traversal with one mutable root as an incorrect provider."""
    source = (ROOT / "src/linux_bitmap_shift_v1.hepta").read_text()
    start = source.index("fn " + old_entry + "(")
    stop = source.index("\nend\n", start) + len("\nend\n")
    text = source[start:stop]
    headers = {name: args.split(",") if args else []
               for name, args in re.findall(r"^block (\w+)\(([^)]*)\)", text, re.M)}
    remove = {name for name, args in headers.items() if args and args[0].endswith(":readbuf")}
    output, source_name, destination_name = [], None, None
    for line in text.splitlines():
        header = re.match(r"(fn|block) (\w+)\(([^)]*)\)(.*)", line)
        if header:
            kind, name, raw, rest = header.groups()
            args = raw.split(",") if raw else []
            source_name = destination_name = None
            if args and args[0].endswith(":readbuf"):
                source_name = args.pop(0).split(":")[0]
                destination_name = args[0].split(":")[0]
            if kind == "fn":
                name = name.replace("_shift_", "_shift_inplace_")
            line = kind + " " + name + "(" + ",".join(args) + ")" + rest
        else:
            if source_name:
                line = re.sub(r"\b" + source_name + r"\b", destination_name, line)
            if line.lstrip().startswith(("branch ", "jump ")):
                def omit(match):
                    name, arguments = match.groups()
                    args = arguments.split(",") if arguments else []
                    return name + "(" + ",".join(args[1:] if name in remove else args) + ")"
                line = re.sub(r"(\w+)\(([^)]*)\)", omit, line)
        output.append(line)
    return "\n".join(output) + "\n"


def control_sources():
    original_source = (ROOT / "src/linux_bitmap_shift_inplace_v1.hepta").read_text()
    for name in CONTROL_NAMES:
        text = original_source
        if name in CONTROL_NAMES[:2]:
            operation = "left" if name == CONTROL_NAMES[0] else "right"
            for width in (32, 64):
                entry = f"native_linux_bitmap_shift_inplace_{operation}{width}_v1"
                start = text.index("fn " + entry + "(")
                stop = text.index("\nend\n", start) + len("\nend\n")
                legacy = aliased_legacy_function(entry.replace("_shift_inplace_", "_shift_"))
                text = text[:start] + legacy + text[stop:]
        elif name == "unmasked-right-tail":
            old = "rs_mask:u64 = int.shr.checked(rs_full,rs_pad)"
            if text.count(old) != 2:
                raise ValueError("Two tail masks required")
            text = text.replace(old, 'rs_mask:u64 = const() {"value":255}')
        elif name == "full-width-carriers":
            old = 'no_mask:u64 = const() {"value":4294967295}'
            if text.count(old) != 4:
                raise ValueError("Four normalization masks required")
            text = text.replace(old, 'no_mask:u64 = const() {"value":18446744073709551615}')
        else:
            old = "  st_len:usize = buffer.len(data)"
            if text.count(old) != 4:
                raise ValueError("Four admission blocks required")
            text = text.replace(old, '  bad_at:usize = const() {"value":0}\n'
                                    '  bad_byte:u8 = const() {"value":0}\n'
                                    '  _ = buffer.store(data,bad_at,bad_byte)\n' + old)
        yield name, text.encode("ascii")


def control_records(name):
    if name not in CONTROL_NAMES:
        raise ValueError("Unknown incorrect provider")
    index = 0
    for entry, (operation, width) in PROFILES.items():
        if name == "destructive-left-forward" and operation != "left":
            continue
        if name in ("destructive-right-backward", "unmasked-right-tail") and operation != "right":
            continue
        initial = original.patterned(3 * width // 8 + 3, 0x85)
        tests = [(width, 3 * width)]
        if name == "unmasked-right-tail":
            initial = b"\xff" * (width // 8 + 3)
            tests = [(0, 1)]
        elif name == "full-width-carriers":
            tests = [(1 << 32 | 1, width + 1), (1, 1 << 32 | width + 1)]
        elif name == "write-before-admission":
            tests = [(0, 32769)]
        for shift, count in tests:
            yield observation(index, "incorrect-provider", name, entry, initial, shift, count, 3)
            index += 1
