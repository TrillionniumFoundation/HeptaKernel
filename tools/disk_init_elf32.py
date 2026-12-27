# SPDX-License-Identifier: GPL-2.0-only
"""Native HIA ELF32 packaging for the disk-init Multiboot image."""
import ctypes as C
from hashlib import sha256
from struct import unpack_from

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER
import disk_init_native_constructors as host

SOURCE = ROOT / "src/disk_init_elf32.hepta"
SOURCE_SHA = "3585005969b44d4b38b8f334f6ead948af87bdd9ce2ac332436f07eeba3dcbda"
OBJECT = "e757a59b5808f7ffaf8f7c20105fa9e9a257d6e60b98c9e9b9aa9fca2bb4a3bb"
SYMBOL = "native_disk_init_elf32"
STEM = "multiboot-elf32"
LIMIT = 8 << 20


def verify_pair(source, target):
    """Read back every translated field and compare the untouched payloads."""
    require(4096 <= len(target) < len(source) <= LIMIT, "ELF32 image lengths")
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    table, count = unpack_from("<Q12xH", source, 40)
    require(9 <= count <= 256 and table >= 4096 and table % 8 == 0 and
            table + 64*count == len(source) and
            unpack_from("<16sHHIQQQI6H", source) ==
            (ident, 2, 62, 1, 0x100010, 64, table, 0, 64, 56, 2, 64, count, count-1),
            "unexpected ELF64 disk image")
    compact, = unpack_from("<I", target, 32)
    require(compact >= 4096 and compact % 4 == 0 and compact + 40*count == len(target) and
            unpack_from("<16sHHIIIII6H", target) ==
            (b"\x7fELF\x01" + ident[5:], 2, 3, 1, 0x100010, 52, compact, 0, 52, 32, 2, 40, count, count-1),
            "unexpected ELF32 disk image")
    sections = [unpack_from("<IIQQQQIIQQ", source, table + i*64) for i in range(count)]
    symbols, strings, names = sections[-3:]
    start, size = symbols[4:6]
    end = start + size
    final = names[4] + names[5]
    require(symbols[1] == 2 and symbols[6] == count-2 and symbols[8:] == (8, 24) and
            strings[1] == names[1] == 3 and size >= 24 and size % 24 == 0 and
            4096 <= start < end == strings[4] < names[4] == end + strings[5] and
            names[4] < final <= table and table-final < 8 and not any(source[final:table]),
            "ELF table order or padding")
    delta = size // 3
    require(compact == ((final-delta+3) & ~3) and target[116:176] == bytes(60) and
            source[176:start] == target[176:start] and
            source[end:final] == target[end-delta:final-delta] and not any(target[final-delta:compact]),
            "ELF payload or string table changed")
    require(unpack_from("<3I", target, 4096) == (0x1badb002, 3, 0xe4524ffb), "Multiboot header changed")
    previous = 4096
    for i, (flags, address) in enumerate(((5, 0x100000), (6, 0x400000))):
        kind, perm, off, va, pa, filesz, memsz, align = unpack_from("<II6Q", source, 64+i*56)
        require((kind, perm, va, pa, align) == (1, flags, address, address, 4096) and
                previous <= off and not off % 4096 and 0 < filesz <= memsz and off + filesz <= start and
                va + memsz <= (0x1000000 if i else 0x400000) and (i or (off == 4096 and filesz >= 16)) and
                unpack_from("<8I", target, 52+i*32) == (kind, off, va, pa, filesz, memsz, perm, align),
                "ELF load segment changed")
        previous = off + filesz
    for i, row in enumerate(sections):
        require(row[0] < names[5] and row[1] in (0, 1, 2, 3, 8) and row[4] <= table and
                (row[1] == 8 or row[4] + row[5] <= table), "unexpected input section")
        if i == count-3:
            row = (*row[:5], size-delta, *row[6:8], 4, 16)
        elif i > count-3:
            row = (*row[:4], row[4]-delta, *row[5:])
        require(unpack_from("<10I", target, compact+i*40) == row, "ELF32 section changed")
    for i in range(size//24):
        index, info, other, section, value, extent = unpack_from("<IBBHQQ", source, start+i*24)
        require(index < strings[5], "symbol outside string table")
        if value > 0xffffffff:
            require(value == 0xffff800000000000 and (info, other, section, extent) == (0, 0, 0xfff1, 0) and
                    index+11 <= strings[5] and source[end+index:end+index+11] == b"HIGH_ALIAS\0",
                    "unsupported address truncation")
            value = 0
        require(unpack_from("<IIIBBH", target, start+i*16) == (index, value, extent, info, other, section),
                "ELF32 symbol changed")
    return dict(input_sha256=sha256(source).hexdigest(), image_sha256=sha256(target).hexdigest(),
                sections=count, symbols=size//24, bytes=len(target))


def compile_writer(directory, compiler):
    compiler = compiler.resolve(strict=True)
    source = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(source).hexdigest() == SOURCE_SHA, "ELF32 compiler or source")
    raw = run(compiler, cwd=directory, input=source, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and
            raw == run(compiler, cwd=directory, input=source, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source == SOURCE.read_bytes(), "unstable ELF32 writer")
    obj = directory / (STEM + ".o")
    obj.write_bytes(raw)
    lib = obj.with_suffix(".so")
    host.link(obj, lib, compiler=compiler)
    writer = getattr(C.CDLL(str(lib.resolve(strict=True))), SYMBOL)
    writer.argtypes = [C.c_void_p, C.c_size_t] * 2
    writer.restype = C.c_int64
    return writer


def emit(writer, source, fill):
    require(4096 <= len(source) <= LIMIT, "ELF writer input length")
    output = C.create_string_buffer(bytes([fill]) * (len(source) + 1), len(source) + 1)
    length = writer(source, len(source), output, len(source))
    require(4096 <= length < len(source) and output.raw[length:] == bytes([fill]) * (len(source)+1-length),
            "ELF writer refusal or overrun")
    return output.raw[:length]


def package(directory, compiler, linked, image):
    writer = compile_writer(directory, compiler)
    source = linked.read_bytes()
    target = emit(writer, source, 0x59)
    require(target == emit(writer, source, 0xad) and source == linked.read_bytes(), "unstable ELF32 output")
    verify_pair(source, target)
    image.write_bytes(target)
    image.chmod(0o700)
    return metadata(directory)


def metadata(directory):
    require(digest(SOURCE) == SOURCE_SHA, "ELF writer source")
    writer = host.verify(STEM, (directory / (STEM + ".o")).read_bytes(), (directory / (STEM + ".so")).read_bytes())
    pair = verify_pair((directory / "guest.elf").read_bytes(), (directory / "guest32.elf").read_bytes())
    return dict(writer=writer, source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, **pair)


def verify(directory, report):
    active = "multiboot_elf32" in report
    require(all((directory / (STEM + suffix)).is_file() == active for suffix in (".o", ".so")),
            "ELF32 writer inventory")
    if active:
        require("native_constructors" in report and report["multiboot_elf32"] == metadata(directory),
                "ELF32 construction evidence")
