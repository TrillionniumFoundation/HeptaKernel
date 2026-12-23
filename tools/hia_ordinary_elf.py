#!/usr/bin/env python3
"""Validate loader-visible metadata of closed ordinary HIA shared objects."""
from __future__ import annotations

import struct


def validate(raw, parsed, expected_exports):
    assert isinstance(raw, bytes) and len(raw) >= 64
    assert raw[:7] == b"\x7fELF\x02\x01\x01"
    assert struct.unpack_from("<HHI", raw, 16) == (3, 62, 1)
    assert struct.unpack_from("<Q", raw, 24)[0] == 0
    assert struct.unpack_from("<H", raw, 52)[0] == 64
    expected = set(expected_exports)
    assert expected and len(expected) == len(expected_exports)
    sections = parsed["sections"]
    text = sections[".text"]
    assert (text["type"], text["flags"]) == (1, 6) and text["size"] > 0
    section_at = struct.unpack_from("<Q", raw, 40)[0]
    section_width, section_count, section_names = struct.unpack_from("<HHH", raw, 58)
    assert section_width == 64 and 0 < section_names < section_count <= 4096
    assert section_at + section_count * section_width <= len(raw)
    assert len(sections) == section_count
    for section in sections.values():
        assert section["offset"] + section["size"] <= len(raw)
        if section["flags"] & 2 and section["size"]:
            assert section["name"] in {".text", ".dynamic", ".dynsym", ".dynstr", ".gnu.hash"}
        assert section["type"] not in (4, 9) or section["size"] == 0
    program_at = struct.unpack_from("<Q", raw, 32)[0]
    program_width, program_count = struct.unpack_from("<HH", raw, 54)
    assert program_width == 56 and 0 < program_count <= 32
    assert program_at + program_width * program_count <= len(raw)
    programs = [struct.unpack_from("<II6Q", raw, program_at + program_width * index)
                for index in range(program_count)]
    loads, dynamics, executable = [], [], []
    for kind, flags, offset, address, physical, size, memory, alignment in programs:
        assert kind in (1, 2, 0x6474e551, 0x6474e552)
        assert offset + size <= len(raw) and size <= memory and address + memory < 1 << 64
        assert flags in (4, 5, 6)
        if kind == 0x6474e551:
            assert flags == 6 and size == memory == 0
        if kind == 2:
            dynamics.append((offset, address, size, memory))
        if kind == 1:
            assert size == memory and offset == address == physical
            assert alignment == 4096
            loads.append((offset, address, size, flags))
            if flags & 1:
                executable.append((offset, address, size, flags))
    assert executable == [(text["offset"], text["address"], text["size"], 5)]
    spans = sorted((address, address + size) for _offset, address, size, _flags in loads if size)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))

    def loaded_section(name, section_type, flags, stride=None):
        section = sections[name]
        assert (section["type"], section["flags"]) == (section_type, flags)
        if stride is not None:
            assert section["stride"] == stride
        assert section["size"] > 0 and section["offset"] == section["address"]
        matches = [(offset, address, size, permission) for offset, address, size, permission in loads
                   if address <= section["address"] and section["address"] + section["size"] <= address + size]
        assert len(matches) == 1 and matches[0][3] == (6 if flags & 1 else 4)
        assert section["data"] == raw[section["offset"]:section["offset"] + section["size"]]
        return section

    dynamic = loaded_section(".dynamic", 6, 3, 16)
    assert dynamics == [(dynamic["offset"], dynamic["address"], dynamic["size"], dynamic["size"])]
    assert dynamic["size"] % 16 == 0
    values, terminated = {}, False
    for tag, value in struct.iter_unpack("<qQ", dynamic["data"]):
        if tag == 0:
            assert value == 0
            terminated = True
        else:
            assert not terminated and tag not in values
            values[tag] = value
    assert terminated and set(values) == {5, 6, 10, 11, 16, 30, 0x6ffffef5}
    assert values[11] == 24 and values[16] == 0 and values[30] == 2
    strings = loaded_section(".dynstr", 3, 2)
    symbols = loaded_section(".dynsym", 11, 2, 24)
    hashes = loaded_section(".gnu.hash", 0x6ffffff6, 2)
    assert dynamic["link"] == symbols["link"] == strings["index"]
    assert hashes["link"] == symbols["index"]
    assert (values[5], values[6], values[10], values[0x6ffffef5]) == (
        strings["address"], symbols["address"], strings["size"], hashes["address"])
    assert symbols["size"] == 24 * (len(expected) + 1) and symbols["data"][:24] == bytes(24)
    assert strings["data"][:1] == strings["data"][-1:] == b"\0"
    names, intervals, name_hashes = [], [], []
    for at in range(24, symbols["size"], 24):
        name_at, info, other, section_index, value, size = struct.unpack_from("<IBBHQQ", symbols["data"], at)
        assert 0 < name_at < strings["size"]
        end = strings["data"].find(b"\0", name_at)
        assert end > name_at
        encoded = strings["data"][name_at:end]
        name = encoded.decode("ascii")
        assert name in expected and name not in names
        symbol = parsed["symbols"][name]
        assert (info, other, section_index) == (18, 0, text["index"])
        assert (info, other, section_index, value, size) == tuple(
            symbol[key] for key in ("info", "other", "section", "value", "size"))
        assert text["address"] <= value < value + size <= text["address"] + text["size"]
        names.append(name)
        intervals.append((name_at, end + 1))
        number = 5381
        for octet in encoded:
            number = (33 * number + octet) & 0xffffffff
        name_hashes.append(number)
    assert set(names) == expected
    intervals.sort()
    assert intervals[0][0] == 1 and intervals[-1][1] == strings["size"]
    assert all(left[1] == right[0] for left, right in zip(intervals, intervals[1:]))
    assert len(hashes["data"]) >= 16
    buckets, first, bloom_count, shift = struct.unpack_from("<4I", hashes["data"])
    assert 0 < buckets <= len(names) and first == 1
    assert 0 < bloom_count <= 4096 and bloom_count & (bloom_count - 1) == 0 and shift < 32
    assert hashes["size"] == 16 + 8 * bloom_count + 4 * buckets + 4 * len(names)
    bloom, bucket_values, chains = [0] * bloom_count, [0] * buckets, []
    bucket_history = []
    for index, number in enumerate(name_hashes):
        bucket = number % buckets
        if not bucket_values[bucket]:
            assert bucket not in bucket_history
            bucket_values[bucket] = index + first
            bucket_history.append(bucket)
        else:
            assert bucket_history[-1] == bucket
        bloom[(number // 64) % bloom_count] |= (1 << (number % 64)) | (1 << ((number >> shift) % 64))
        last = index + 1 == len(names) or name_hashes[index + 1] % buckets != bucket
        chains.append((number & ~1) | int(last))
    expected_hash = struct.pack("<4I", buckets, first, bloom_count, shift)
    expected_hash += struct.pack("<" + str(bloom_count) + "Q", *bloom)
    expected_hash += struct.pack("<" + str(buckets + len(chains)) + "I", *bucket_values, *chains)
    assert hashes["data"] == expected_hash
    return {"dynamic_symbol_names": names, "loader_metadata_checked": True}
