#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Structural observer for the export-only kernel-buffer draft contract 7.

No compiler, linker or native code is invoked. Supplied signatures are authored
independently of the object. This observer is not an ordinary native gate,
a mixed-profile composition gate, or a physical/task authority proof.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Kernel-buffer structural binding requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from hia_link_scalar_support import elf

PROFILE = "hepta.hia.program.kernel-buf.v1"
SECTION, MAGIC, CONTRACT = ".hia.kbuf", b"HIAKBF01", 7
PARAMETERS = (1, 2, 3, 4, 5, 6, 7, 10, 11, 12, 13, 14, 15)
RESULTS = (0, 1, 2, 3, 4, 5, 10, 11, 12, 13, 14, 15, 16)
SECTION_ORDER = ("", ".text", ".symtab", ".strtab", ".shstrtab",
                 ".note.GNU-stack", ".rela.text", SECTION)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _header(raw, kinds, *, object_file=False):
    assert len(raw) >= 64
    assert raw[:7] == b"\x7fELF\x02\x01\x01"
    kind, machine, version = struct.unpack_from("<HHI", raw, 16)
    assert kind in kinds and machine == 62 and version == 1
    assert struct.unpack_from("<H", raw, 52)[0] == 64
    section_at = struct.unpack_from("<Q", raw, 40)[0]
    stride, count, names = struct.unpack_from("<HHH", raw, 58)
    assert stride == 64 and 0 < names < count
    assert section_at >= 64 and section_at + count * stride <= len(raw)
    if object_file:
        assert count == 8 and names == 4
        assert struct.unpack_from("<Q", raw, 24)[0] == 0
        assert struct.unpack_from("<Q", raw, 32)[0] == 0
        assert struct.unpack_from("<HH", raw, 54) == (0, 0)
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, section_at + i * stride)
            for i in range(count)]
    names_row = rows[names]
    assert names_row[1] == 3
    assert names_row[4] + names_row[5] <= len(raw)
    strings = raw[names_row[4]:names_row[4] + names_row[5]]
    seen = []
    for row in rows:
        assert row[0] < len(strings)
        stop = strings.find(b"\0", row[0])
        assert stop >= 0
        name = strings[row[0]:stop].decode()
        assert name not in seen
        seen.append(name)
        if row[1] != 8:
            assert row[4] + row[5] <= len(raw)
    if object_file:
        assert tuple(seen) == SECTION_ORDER
        assert rows[0] == (0,) * 10
    return elf(raw)


def inspect_object(raw, *, exports):
    """Require an exact ordered signature inventory.

    Each value is (parameter_type_codes, result_type_code, effects, call_sites).
    No imports exist in this profile; every supplied call_sites value is zero.
    """
    assert isinstance(exports, dict) and 1 <= len(exports) <= 128
    parsed = _header(raw, (1,), object_file=True)
    sections = parsed["sections"]
    assert tuple(sections) == SECTION_ORDER
    text_section = sections[".text"]
    assert (text_section["type"], text_section["flags"], text_section["alignment"],
            text_section["address"], text_section["offset"]) == (1, 6, 16, 0, 64)
    text = text_section["data"]
    assert text and len(text) == text_section["size"]
    symbols = sections[".symtab"]
    assert (symbols["type"], symbols["flags"], symbols["link"], symbols["info"],
            symbols["alignment"], symbols["stride"]) == (2, 0, 3, 2, 8, 24)
    assert symbols["size"] == (len(exports) + 2) * 24
    assert len(parsed["records"]) == len(exports) + 2
    null = parsed["records"][0]
    assert (null["name"], null["info"], null["other"], null["section"],
            null["value"], null["size"]) == ("", 0, 0, 0, 0, 0)
    local = parsed["records"][1]
    assert (local["name"], local["info"], local["other"], local["section"],
            local["value"], local["size"]) == ("", 3, 0, 1, 0, 0)
    for name in (".strtab", ".shstrtab"):
        section = sections[name]
        assert (section["type"], section["flags"], section["alignment"]) == (3, 0, 1)
    note = sections[".note.GNU-stack"]
    assert (note["type"], note["flags"], note["size"], note["alignment"]) == (1, 0, 0, 1)
    rel = sections[".rela.text"]
    assert (rel["type"], rel["flags"], rel["size"], rel["link"], rel["info"],
            rel["alignment"], rel["stride"], rel["data"]) == (4, 0, 0, 2, 1, 8, 24, b"")
    metadata = sections[SECTION]
    assert (metadata["type"], metadata["flags"], metadata["alignment"],
            metadata["stride"], metadata["link"], metadata["info"]) == (1, 0, 8, 0, 0, 0)
    data = metadata["data"]
    assert data[:8] == MAGIC
    assert struct.unpack_from("<3Q", data, 8) == (1, len(exports), 320)
    assert len(data) == metadata["size"] == 32 + len(exports) * 320
    records = []
    for index, expected_name in enumerate(exports):
        at = 32 + index * 320
        kind, length, arity, result, effects = struct.unpack_from("<5Q", data, at)
        assert kind == 2 and 0 < length <= 128 and arity <= 6
        slots = struct.unpack_from("<16Q", data, at + 40)
        assert not any(slots[arity:])
        params = list(slots[:arity])
        assert all(t in PARAMETERS for t in params) and result in RESULTS
        words = sum(2 if t in (6, 7) else 1 for t in params)
        assert words <= 6
        assert effects & ~62 == 0
        name_bytes = data[at + 168:at + 296]
        assert not any(name_bytes[length:]) and b"\0" not in name_bytes[:length]
        name = name_bytes[:length].decode()
        assert name == expected_name
        symbol_index, calls, contract = struct.unpack_from("<3Q", data, at + 296)
        assert symbol_index == index + 2 and calls == 0 and contract == CONTRACT
        assert (params, result, effects, calls) == exports[name]
        symbol = parsed["records"][symbol_index]
        assert (symbol["name"], symbol["info"], symbol["other"], symbol["section"]) == (name, 18, 0, 1)
        assert 0 <= symbol["value"] < symbol["value"] + symbol["size"] <= len(text)
        records.append(dict(name=name, kind=kind, parameters=params, result=result,
                            effects=effects, calls=calls, contract=contract,
                            symbol=symbol_index, register_words=words))
    assert list(parsed["symbols"]) == list(exports)
    intervals = sorted((parsed["symbols"][name]["value"],
                        parsed["symbols"][name]["value"] + parsed["symbols"][name]["size"])
                       for name in exports)
    assert all(left[1] <= right[0] for left, right in zip(intervals, intervals[1:]))
    return dict(schema="heptakernel.kernel-buffer-object.v1",
                object_sha256=sha(raw), text_sha256=sha(text), text_bytes=len(text),
                metadata_sha256=sha(data), metadata_bytes=len(data),
                metadata_section=SECTION, metadata_magic=MAGIC.decode(), contract=CONTRACT,
                records=records, relocations=[], import_count=0,
                ordinary_abi_present=False, native_prelink_gate=False,
                mixed_profile_composition_qualified=False,
                physical_ownership_proved=False, task_identity_proved=False)


def linked_binding(raw, linked, *, exports):
    """Bind one complete unchanged object and its whole metadata in ELF64."""
    contract = inspect_object(raw, exports=exports)
    final_raw = linked if isinstance(linked, bytes) else Path(linked).read_bytes()
    original = _header(raw, (1,), object_file=True)
    final = _header(final_raw, (2, 3))
    assert SECTION in final["sections"]
    assert final["sections"][SECTION]["data"] == original["sections"][SECTION]["data"]
    assert not any(s["size"] for s in final["sections"].values() if s["type"] in (4, 9))
    bases = set()
    text_section = final["sections"][".text"]
    for name in exports:
        before, after = original["symbols"][name], final["symbols"][name]
        assert (after["info"], after["other"], after["section"], after["size"]) == (
            before["info"], before["other"], text_section["index"], before["size"])
        bases.add(after["value"] - before["value"])
    assert len(bases) == 1
    base = bases.pop()
    text = original["sections"][".text"]["data"]
    start = base - text_section["address"]
    assert 0 <= start and start + len(text) <= len(text_section["data"])
    assert text_section["data"][start:start + len(text)] == text
    return dict(schema="heptakernel.kernel-buffer-linked-text.v1",
                object_sha256=sha(raw), linked_sha256=sha(final_raw), base=base,
                text_bytes=len(text), text_sha256=sha(text),
                metadata_sha256=contract["metadata_sha256"],
                complete_object_text_preserved=True, complete_metadata_preserved=True,
                instruction_bytes_rewritten=False, native_prelink_gate=False,
                physical_ownership_proved=False, task_identity_proved=False)
