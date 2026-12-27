#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded HIA compiler for one Multiboot-to-long-mode contract."""
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hia_vm_views_overlay as base

PROFILE = "hepta.hia.program.start32.v1"
COMPILER_PROFILE = "hepta.hia.start32-compiler.v1"
MAGIC = b"HIAS3201"
SECTION = ".hia.Babi"
# Symbols and section names are emitted by the native compiler. Relocations
# bind the first GDT, stack, page table and selected 64-bit public export.
SYMBOLS = ("protected32", "boot_tables_ready", "boot_transfer_site", "_start",
           "boot_request", "gdt_ptr", "boot_top", "pml4", "native_disk_init_bootflow")
SECTIONS = (".text.boot", ".symtab", ".strtab", ".shstrtab", ".note.GNU-stack",
            ".rela.text.boot", SECTION)
SCHEMA = (
    ("exports", ("_start",)),
    ("multiboot32", ("boot_request", "gdt_ptr", "protected32", 8)),
    ("segments32", (16, "boot_top")),
    ("paging32", ("pml4", 2166784, 32, 2304, 2147549184)),
    ("farjump", ("native_disk_init_bootflow", 24)),
)


def table(names):
    return b"\0" + b"".join(name.encode() + b"\0" for name in names)


def parser(words):
    fields = ["    mismatch = 0"]
    for name, params in SCHEMA:
        fields.extend((f"    start32_word(s, w, @{name}@)", "    adjacent(w)", "    expect(s, w, 40)"))
        for i, operand in enumerate(params):
            if i:
                fields.append("    expect(s, w, 44)")
            if isinstance(operand, str):
                fields.append(f"    start32_word(s, w, @{operand}@)")
            else:
                fields.append(f"    mismatch = mismatch | (expect(s, w, 259) ^ {operand})")
        fields.extend(("    expect(s, w, 41)", "    expect(s, w, 10)"))
        for keyword in (name, *params):
            if isinstance(keyword, str) and keyword not in words:
                words[keyword] = max(words.values()) + 1
    return "\n".join(fields)


def source(gen, byte_author, *, bridge=False):
    # Keep the compiler-only bridge unmodified. This profile adds a typed
    # parser and ELF backend without granting the generic view ABI any
    # additional privilege or changing its limits.
    with patch.multiple(base, COMPILER_PROFILE=COMPILER_PROFILE, COMPILER_INSTRUCTIONS=11264):
        text, words, mapping, rows = original(gen, byte_author, bridge=True)
    if bridge:
        return text, words, mapping, rows
    words[PROFILE] = max(words.values()) + 1
    marker = f"        if get(w, 8) == @{COMPILER_PROFILE}@:\n"
    text = base.once(text, marker, f"""        if get(w, 8) == @{PROFILE}@:
            start32_word(s, w, @{PROFILE}@)
            separated(w)
            start32_word(s, w, @selfhost_elf@)
            expect(s, w, 10)
            start32_read(s, w)
            if get(w, 40) != 0:
                return 4294967295
            put(w, 48, 1)
            start32_object(o, w)
            size = get(w, 56)
            if size > length(o):
                return 4294967294
            put(w, 56, 0)
            put(w, 48, 2)
            start32_object(o, w)
            if get(w, 40) != 0 or get(w, 56) != size:
                return 4294967295
            return size
""" + marker)
    strings, names = table(SYMBOLS), table(SECTIONS)
    def slot(name):
        return strings.index(name.encode() + b"\0")
    def section(index, kind):
        return (kind << 32) | names.index(SECTIONS[index - 1].encode() + b"\0")
    text += f"""
def start32_word(s:readbuf, w:mutbuf, token:u64) -> u64:
    if get(w, 32) != 0:
        return fail(w, 85)
    return expect(s, w, token)

def start32_read(s:readbuf, w:mutbuf) -> u64:
{parser(words)}
    expect(s, w, 0)
    if mismatch != 0:
        return fail(w, 85)
    return 0

def start32_symbol(o:mutbuf, w:mutbuf, name:u64, info:u64, section:u64, addr:u64, size:u64) -> u64:
    emit8(o, w, (section << 48) | (info << 32) | name)
    emit8(o, w, addr)
    emit8(o, w, size)
    return 0

def start32_rela(o:mutbuf, w:mutbuf, at:u64, target:u64, extra:u64) -> u64:
    emit8(o, w, at - 64)
    emit8(o, w, (target << 32) | 10)
    emit8(o, w, extra)
    return 0

def start32_object(o:mutbuf, w:mutbuf) -> u64:
    elf_begin(o, w)
    # Multiboot enters with EAX and EBX live. Save both before LGDT.
    emit(o, w, 250)
    emit(o, w, 252)
    emit(o, w, 163)
    magic = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, {0x1d89}, 2)
    info = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, {0x15010f}, 3)
    descriptor = get(w, 56)
    emit4(o, w, 0)
    emit(o, w, 234)
    cs32 = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, 8, 2)
    # Install the data segments and aligned physical stack.
    protected = get(w, 56) - 64
    emit4(o, w, {0x10b866})
    emit_bytes(o, w, {0xd88e}, 2)
    emit_bytes(o, w, {0xc08e}, 2)
    emit_bytes(o, w, {0xd08e}, 2)
    emit(o, w, 188)
    stack = get(w, 56)
    emit4(o, w, 0)
    # CR4 masks and PAE. Load CR3 from the linked table base.
    ready = get(w, 56) - 64
    emit_bytes(o, w, {0xe0200f}, 3)
    emit(o, w, 37)
    emit4(o, w, {0xffffffff ^ 0x211000})
    emit_bytes(o, w, {0x20c883}, 3)
    emit_bytes(o, w, {0xe0220f}, 3)
    emit(o, w, 184)
    pages = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, {0xd8220f}, 3)
    # EFER.LME and NXE, then CR0.PG and WP.
    emit(o, w, 185)
    emit4(o, w, {0xc0000080})
    emit_bytes(o, w, {0x320f}, 2)
    emit(o, w, 13)
    emit4(o, w, 2304)
    emit_bytes(o, w, {0x300f}, 2)
    emit_bytes(o, w, {0xc0200f}, 3)
    emit(o, w, 13)
    emit4(o, w, 2147549184)
    emit_bytes(o, w, {0xc0220f}, 3)
    # EA ptr16:32 with a real R_X86_64_32 fixup.
    jump = get(w, 56) - 64
    emit(o, w, 234)
    cs64 = get(w, 56)
    emit4(o, w, 0)
    emit_bytes(o, w, 24, 2)
    extent = get(w, 56) - 64
    align8(o, w)
    symbols = get(w, 56)
    start32_symbol(o, w, 0, 0, 0, 0, 0)
    start32_symbol(o, w, {slot("protected32")}, 0, 1, protected, 0)
    start32_symbol(o, w, {slot("boot_tables_ready")}, 0, 1, ready, 0)
    start32_symbol(o, w, {slot("boot_transfer_site")}, 0, 1, jump, 0)
    start32_symbol(o, w, {slot("_start")}, 18, 1, 0, extent)
    start32_symbol(o, w, {slot("boot_request")}, 16, 0, 0, 0)
    start32_symbol(o, w, {slot("gdt_ptr")}, 16, 0, 0, 0)
    start32_symbol(o, w, {slot("boot_top")}, 16, 0, 0, 0)
    start32_symbol(o, w, {slot("pml4")}, 16, 0, 0, 0)
    start32_symbol(o, w, {slot("native_disk_init_bootflow")}, 16, 0, 0, 0)
    strings = get(w, 56)
{byte_author(strings.hex())}    names = get(w, 56)
{byte_author(names.hex())}    align8(o, w)
    relocs = get(w, 56)
    start32_rela(o, w, magic, 5, 0)
    start32_rela(o, w, info, 5, 8)
    start32_rela(o, w, descriptor, 6, 0)
    start32_rela(o, w, cs32, 1, 0)
    start32_rela(o, w, stack, 7, 0)
    start32_rela(o, w, pages, 8, 0)
    start32_rela(o, w, cs64, 9, 0)
    abi = get(w, 56)
    emit8(o, w, {int.from_bytes(MAGIC, "little")})
    emit8(o, w, 36)
    emit8(o, w, extent)
    emit8(o, w, protected)
    emit8(o, w, ready)
    emit8(o, w, jump)
    emit8(o, w, 7)
    emit8(o, w, 24)
    headers = get(w, 56)
    if get(w, 48) == 2:
        put(o, 40, headers)
        write4(o, 60, 262152)
    elf_section(o, w, 0, 0, 0, 0, 0, 0, 0)
    elf_section(o, w, {section(1, 1)}, 6, 64, extent, 0, 16, 0)
    elf_section(o, w, {section(2, 2)}, 0, symbols, 240, {4 << 32 | 3}, 8, 24)
    elf_section(o, w, {section(3, 3)}, 0, strings, {len(strings)}, 0, 1, 0)
    elf_section(o, w, {section(4, 3)}, 0, names, {len(names)}, 0, 1, 0)
    elf_section(o, w, {section(5, 1)}, 0, relocs, 0, 0, 1, 0)
    elf_section(o, w, {section(6, 4)}, 0, relocs, 168, {1 << 32 | 2}, 8, 24)
    elf_section(o, w, {section(7, 1)}, 0, abi, 64, 0, 8, 0)
    return 0
"""
    return text, words, mapping, rows


original = base.source

if __name__ == "__main__":
    with patch.multiple(base, source=source, COMPILER_PROFILE=COMPILER_PROFILE, COMPILER_INSTRUCTIONS=11264):
        base.main()
