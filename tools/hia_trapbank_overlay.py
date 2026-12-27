#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Lower a complete IST1 vector table to one native, relocatable code section."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_start32_overlay as entry

PROFILE = "hepta.hia.program.trapbank.v1"
COMPILER_PROFILE = "hepta.hia.trapbank-compiler.v1"
SECTION = ".hia.Cabi"
MAGIC = b"HIATBK01"
ERRORS = (8, 10, 11, 12, 13, 14, 17, 21, 29, 30)
STOP = "native_disk_init_stop_start"
SCHEMA = (("vectors", ("trap_stubs_start", "trap_direct_end", 256)),
          ("hardware_errors", ERRORS),
          ("ist1", (STOP, 56)))


def source(gen, byte_author, *, bridge=False):
    # Share the bounded token parser, ELF writer and compiler-only bridge.
    with patch.multiple(entry, PROFILE=PROFILE, COMPILER_PROFILE=COMPILER_PROFILE, SCHEMA=SCHEMA):
        text, words, mapping, rows = entry.source(gen, byte_author, bridge=bridge)
    if bridge:
        return text, words, mapping, rows
    text = text[:text.index("def start32_rela(")]
    text = text.replace("start32_object(o, w)", "trapbank_object(o, w)")
    strings = entry.table(("trap_stubs_start", "trap_direct_end", STOP))
    sections = (*entry.SECTIONS[:-1], SECTION)
    names = entry.table(sections)
    def section(index, kind):
        return (kind << 32) | names.index(sections[index-1].encode() + b"\0")
    hardware = " or ".join(f"vector == {n}" for n in ERRORS)
    # Scratch words hold one start offset and one string offset per
    # vector. The parser is finished and no general HIA pass runs here.
    text += f"""
def trapbank_object(o:mutbuf, w:mutbuf) -> u64:
    elf_begin(o, w)
    vector = 0
    while vector < 256:
        put(w, 1024 + vector * 8, get(w, 56) - 64)
        hardware = 0
        if {hardware}:
            hardware = 1
        if hardware == 0:
            emit_bytes(o, w, 106, 2)
        if vector < 128:
            emit(o, w, 106)
            emit(o, w, vector)
        else:
            emit(o, w, 104)
            emit4(o, w, vector)
        # E9 rel32. The linker resolves the IST1 gate displacement.
        emit(o, w, 233)
        emit4(o, w, 0)
        vector = vector + 1
    extent = get(w, 56) - 64
    put(w, 3072, extent)
    strings = get(w, 56)
{byte_author(strings.hex())}    vector = 0
    hundreds = 0
    tens = 0
    ones = 0
    while vector < 256:
        put(w, 3080 + vector * 8, get(w, 56) - strings)
        emit_bytes(o, w, {int.from_bytes(b"trap_", "little")}, 5)
        if hundreds != 0:
            emit(o, w, 48 + hundreds)
        if hundreds != 0 or tens != 0:
            emit(o, w, 48 + tens)
        emit(o, w, 48 + ones)
        emit(o, w, 0)
        ones = ones + 1
        if ones == 10:
            ones = 0
            tens = tens + 1
            if tens == 10:
                tens = 0
                hundreds = hundreds + 1
        vector = vector + 1
    names = get(w, 56)
{byte_author(names.hex())}    align8(o, w)
    symbols = get(w, 56)
    start32_symbol(o, w, 0, 0, 0, 0, 0)
    start32_symbol(o, w, 1, 0, 1, 0, 0)
    vector = 0
    while vector < 256:
        name = get(w, 3080 + vector * 8)
        pos = get(w, 1024 + vector * 8)
        size = get(w, 1032 + vector * 8) - pos
        start32_symbol(o, w, name, 0, 1, pos, size)
        vector = vector + 1
    start32_symbol(o, w, {strings.index(b"trap_direct_end")}, 0, 1, extent, 0)
    start32_symbol(o, w, {strings.index(STOP.encode())}, 16, 0, 0, 0)
    relocs = get(w, 56)
    vector = 0
    while vector < 256:
        emit8(o, w, get(w, 1032 + vector * 8) - 4)
        emit8(o, w, {259 << 32 | 2})
        emit8(o, w, 18446744073709551612)
        vector = vector + 1
    abi = get(w, 56)
    emit8(o, w, {int.from_bytes(MAGIC, "little")})
    emit8(o, w, 37)
    emit8(o, w, extent)
    emit8(o, w, 256)
    emit8(o, w, {sum(1 << n for n in ERRORS)})
    emit8(o, w, 56)
    emit8(o, w, 259)
    emit8(o, w, 2)
    headers = get(w, 56)
    if get(w, 48) == 2:
        put(o, 40, headers)
        write4(o, 60, 262152)
    elf_section(o, w, 0, 0, 0, 0, 0, 0, 0)
    elf_section(o, w, {section(1, 1)}, 6, 64, extent, 0, 1, 0)
    elf_section(o, w, {section(2, 2)}, 0, symbols, 6240, {259 << 32 | 3}, 8, 24)
    elf_section(o, w, {section(3, 3)}, 0, strings, names - strings, 0, 1, 0)
    elf_section(o, w, {section(4, 3)}, 0, names, {len(names)}, 0, 1, 0)
    elf_section(o, w, {section(5, 1)}, 0, symbols, 0, 0, 1, 0)
    elf_section(o, w, {section(6, 4)}, 0, relocs, 6144, {1 << 32 | 2}, 8, 24)
    elf_section(o, w, {section(7, 1)}, 0, abi, 64, 0, 8, 0)
    return 0
"""
    return text, words, mapping, rows


if __name__ == "__main__":
    with patch.multiple(entry.base, source=source, COMPILER_PROFILE=COMPILER_PROFILE, COMPILER_INSTRUCTIONS=11264):
        entry.base.main()
