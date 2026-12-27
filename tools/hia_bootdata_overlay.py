#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author native HIA support for the disk-init data-only layout object."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_start32_overlay as entry

PROFILE = "hepta.hia.program.bootdata.v1"
COMPILER_PROFILE = "hepta.hia.bootdata-compiler.v1"
MAGIC = b"HIADAT01"
SECTION = ".hia.Dabi"
SECTIONS = (".text", ".data", ".bss", ".multiboot", ".text.boot", ".rodata",
            ".note.GNU-stack", ".symtab", ".strtab", ".shstrtab", SECTION)
SCHEMA = (("regions", (139264, 718520, 2560, 168, 157)),)
KEYS = ("absolute", "writable", "reserve", "handoff", "readonly", "publish", "blank",
        "records", "arguments", "framewords", "stopwords", "pagetables")


def source(gen, byte_author, *, bridge=False):
    with patch.multiple(entry, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE, SCHEMA=SCHEMA):
        text, words, mapping, rows = entry.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    for keyword in KEYS:
        if keyword not in words:
            words[keyword] = max(words.values()) + 1
    symbol = text[text.index("def start32_symbol("):text.index("def start32_rela(")]
    text = text[:text.index("def start32_read(")] + symbol
    text = text.replace("start32_object(o, w)", "bootdata_object(o, w)")
    names = entry.table(SECTIONS)
    def section(index, kind):
        return (kind << 32) | names.index(SECTIONS[index-1].encode() + b"\0")
    # Scratch regions, disjoint from the lexical state: 168 symbol
    # records at 1024, strings at 8192 and the five buffers at 24576.
    text += f"""
def bootdata_labels(s:readbuf, w:mutbuf) -> u64:
    pos = 1
    store(w, 8192, 0)
    index = 0
    while index < 168:
        if index == 157:
            start32_word(s, w, @publish@)
            expect(s, w, 10)
        tag = get(w, 8)
        section = 0
        limit = 0
        if tag == @absolute@:
            section = 65521
            limit = 18446744073709551615
        if tag == @writable@:
            section = 2
            limit = 139264
        if tag == @reserve@:
            section = 3
            limit = 718520
        if tag == @handoff@:
            section = 5
        if tag == @readonly@:
            section = 6
            limit = 2560
        if section == 0 or (index >= 157 and (section == 5 or section == 65521)):
            return fail(w, 85)
        start32_word(s, w, tag)
        adjacent(w)
        expect(s, w, 40)
        begin = get(w, 24) + 1
        end = get(w, 0) - 1
        if get(w, 40) != 0 or get(w, 32) != 1 or end <= begin or end - begin > 64:
            return fail(w, 85)
        expect(s, w, 261)
        expect(s, w, 44)
        offset = expect(s, w, 259)
        expect(s, w, 41)
        expect(s, w, 10)
        if get(w, 40) != 0 or offset > limit:
            return fail(w, 85)
        record = 1024 + index * 32
        put(w, record, section)
        put(w, record + 8, pos)
        put(w, record + 16, offset)
        put(w, record + 24, end - begin)
        previous = 0
        while previous < index:
            old = 1024 + previous * 32
            if get(w, old + 24) == end - begin:
                addr = 8192 + get(w, old + 8)
                j = 0
                while j < end - begin and byte(w, addr + j) == byte(s, begin + j):
                    j = j + 1
                if j == end - begin:
                    return fail(w, 85)
            previous = previous + 1
        while begin < end:
            store(w, 8192 + pos, byte(s, begin))
            pos = pos + 1
            begin = begin + 1
        store(w, 8192 + pos, 0)
        pos = pos + 1
        index = index + 1
    put(w, 992, pos)
    return 0

def bootdata_words(s:readbuf, w:mutbuf, kind:u64, base:u64, count:u64) -> u64:
    start32_word(s, w, kind)
    adjacent(w)
    expect(s, w, 40)
    i = 0
    while i < count:
        if i != 0:
            expect(s, w, 44)
        word = expect(s, w, 259)
        if get(w, 40) != 0:
            return fail(w, 85)
        put(w, base + 8 * i, word)
        i = i + 1
    expect(s, w, 41)
    expect(s, w, 10)
    return 0

def start32_read(s:readbuf, w:mutbuf) -> u64:
{region_parser(words)}
    if get(w, 40) != 0 or mismatch != 0:
        return fail(w, 85)
    bootdata_labels(s, w)
    if get(w, 40) != 0:
        return fail(w, 85)
    if get(w, 8) == @blank@:
        start32_word(s, w, @blank@)
        expect(s, w, 10)
        fill_range(w, 24576, 14976, 0)
    else:
        bootdata_words(s, w, @records@, 24576, 294)
        bootdata_words(s, w, @arguments@, 26928, 33)
        bootdata_words(s, w, @framewords@, 27192, 5)
        bootdata_words(s, w, @stopwords@, 27232, 4)
        bootdata_words(s, w, @pagetables@, 27264, 1536)
        if get(w, 27184) > 16777215:
            return fail(w, 85)
    expect(s, w, 0)
    return 0

def bootdata_copy(o:mutbuf, w:mutbuf, dest:u64, src:u64, count:u64) -> u64:
    i = 0
    while i < count:
        store(o, dest + i, byte(w, src + i))
        i = i + 1
    return 0

def bootdata_object(o:mutbuf, w:mutbuf) -> u64:
    elf_begin(o, w)
    data = 4096
    multiboot = 143360
    ro = 143376
    symbols = 145936
    if get(w, 48) == 2:
        fill_range(o, 64, symbols - 64, 0)
        bootdata_copy(o, w, multiboot, 24576, 12)
        # Initial GDT, request, source pointer, callback/capture and tables.
        bootdata_copy(o, w, data, 24576 + 12, 72)
        bootdata_copy(o, w, data + 80, 24576 + 2320, 32)
        bootdata_copy(o, w, data + 704, 26928 + 128, 8)
        bootdata_copy(o, w, data + 856, 26928 + 136, 16)
        bootdata_copy(o, w, data + 126976, 27264, 12288)
        # Descriptor pointers, request, trap table and user links.
        bootdata_copy(o, w, ro, 24576 + 84, 10)
        bootdata_copy(o, w, ro + 16, 24576 + 94, 10)
        bootdata_copy(o, w, ro + 32, 24576 + 104, 2216)
        bootdata_copy(o, w, ro + 2248, 26928 + 152, 107)
        bootdata_copy(o, w, ro + 2360, 26928, 128)
        bootdata_copy(o, w, ro + 2488, 27192, 40)
        bootdata_copy(o, w, ro + 2528, 27232, 32)
    put(w, 56, symbols)
    start32_symbol(o, w, 0, 0, 0, 0, 0)
    index = 0
    while index < 168:
        record = 1024 + index * 32
        binding = 0
        if index >= 157:
            binding = 16
        start32_symbol(o, w, get(w, record + 8), binding, get(w, record), get(w, record + 16), 0)
        index = index + 1
    strings = get(w, 56)
    names = strings + get(w, 992)
    if get(w, 48) == 2:
        bootdata_copy(o, w, strings, 8192, names - strings)
    put(w, 56, names)
{byte_author(names.hex())}    align8(o, w)
    abi = get(w, 56)
    emit8(o, w, {int.from_bytes(MAGIC, "little")})
    emit8(o, w, 38)
    emit8(o, w, 168)
    emit8(o, w, 157)
    emit8(o, w, 139264)
    emit8(o, w, 718520)
    emit8(o, w, 2560)
    emit8(o, w, 12)
    headers = get(w, 56)
    if get(w, 48) == 2:
        put(o, 40, headers)
        write4(o, 60, {10 << 16 | 12})
    elf_section(o, w, 0, 0, 0, 0, 0, 0, 0)
    elf_section(o, w, {section(1, 1)}, 6, 64, 0, 0, 1, 0)
    elf_section(o, w, {section(2, 1)}, 3, data, 139264, 0, 4096, 0)
    elf_section(o, w, {section(3, 8)}, 3, multiboot, 718520, 0, 4096, 0)
    elf_section(o, w, {section(4, 1)}, 2, multiboot, 12, 0, 4, 0)
    elf_section(o, w, {section(5, 1)}, 6, multiboot + 12, 0, 0, 1, 0)
    elf_section(o, w, {section(6, 1)}, 2, ro, 2560, 0, 16, 0)
    elf_section(o, w, {section(7, 1)}, 0, symbols, 0, 0, 1, 0)
    elf_section(o, w, {section(8, 2)}, 0, symbols, 4056, {158 << 32 | 9}, 8, 24)
    elf_section(o, w, {section(9, 3)}, 0, strings, names - strings, 0, 1, 0)
    elf_section(o, w, {section(10, 3)}, 0, names, {len(names)}, 0, 1, 0)
    elf_section(o, w, {section(11, 1)}, 0, abi, 64, 0, 8, 0)
    return 0
"""
    return text, words, mapping, rows


def region_parser(words):
    with patch.object(entry, "SCHEMA", SCHEMA):
        return entry.parser(words)


if __name__ == "__main__":
    with patch.multiple(entry.base, source=source, COMPILER_PROFILE=COMPILER_PROFILE, COMPILER_INSTRUCTIONS=11264):
        entry.base.main()
