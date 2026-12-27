# SPDX-License-Identifier: GPL-2.0-only
"""Use native HIA to publish a single kernel-tlb ET_REL entry."""
import ctypes as C
from hashlib import sha256
from re import fullmatch
from struct import unpack_from

from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_tables import COMPILER
import disk_init_native_constructors as host

SOURCE = ROOT / "src/disk_init_elf_export.hepta"
SOURCE_SHA = "0b2f891482e6d6c4b3989e23bbd856ed16ebb71d3b75dd3c0553dedb98d4608e"
OBJECT = "c3c616732ba81b6ebbcb948132e6279769e88cbeae566c3ee32a16ecc3cea838"
SYMBOL = "native_disk_init_elf_export"
STEM = "kernel-export"
LIMIT = 1 << 20


VIEWS = "native_disk_init_snapshot_views"
EXPORTS = {
    "boot-observe": ("native_disk_init_boot_observe",),
    "controls-original": ("native_disk_init_fault_controls",),
    "fault-capture": ("native_disk_init_fault_capture",),
    "loader-original": ("native_disk_init_loader_alias_retire_start",),
    "loader-context": ("native_disk_init_loader_context", "native_disk_init_loader_views"),
    "loader-claim": ("native_disk_init_loader_views",),
    "snapshot-original": ("native_vfs_snapshot",),
    "snapshot-import": ("native_disk_init_snapshot_import", VIEWS),
    "snapshot-start": (VIEWS,),
    "snapshot-direct": (VIEWS,),
    "snapshot-copy": (VIEWS,),
    "slot-snapshot": (VIEWS,),
}


def verify_pair(source, target, symbol):
    """Re-read the complete ET_REL input and its named counterpart."""
    label = symbol.encode("ascii")
    require(fullmatch(rb"native_[a-z0-9_]{1,56}", label), "unexpected kernel export name")
    require(656 <= len(source) <= LIMIT and 584 <= len(target) < len(source)+64, "invalid ET_REL bounds")
    size, = unpack_from("<Q", source, len(source)-448+96)
    end = 64 + size
    symbols = (end+7) & ~7
    names = symbols + 72
    original = names + 64
    compact = (names + len(label) + 51 + 7) & ~7
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    require(size and original + 448 == len(source) and compact + 384 == len(target) and
            not any(source[end:symbols]), "invalid kernel text or padding")
    for raw, table, count, strings in ((source, original, 7, 4), (target, compact, 6, 5)):
        require(unpack_from("<16sHHIQQQI6H", raw) ==
                (ident, 1, 62, 1, 0, 0, table, 0, 64, 0, 0, 64, count, strings), "invalid ELF header")
    before = [unpack_from("<IIQQQQIIQQ", source, original+64*i) for i in range(7)]
    after = [unpack_from("<IIQQQQIIQQ", target, compact+64*i) for i in range(6)]
    require(before == [
        (0,)*10, (1, 1, 6, 0, 64, size, 0, 0, 16, 0), (7, 2, 0, 0, symbols, 72, 3, 2, 8, 24),
        (15, 3, 0, 0, names, 4, 0, 0, 1, 0), (23, 3, 0, 0, names+4, 60, 0, 0, 1, 0),
        (33, 1, 0, 0, original, 0, 0, 0, 1, 0), (49, 4, 0, 0, original, 0, 2, 1, 8, 24)
    ] and after == [
        (0,)*10, (27, 1, 6, 0, 64, size, 0, 0, 16, 0), (33, 1, 0, 0, end, 0, 0, 0, 1, 0),
        (1, 2, 0, 0, symbols, 72, 4, 2, 8, 24), (9, 3, 0, 0, names, len(label)+2, 0, 0, 1, 0),
        (17, 3, 0, 0, names+len(label)+2, 49, 0, 0, 1, 0)
    ], "invalid section inventory")
    index, info, other, section, entry, extent = unpack_from("<IBBHQQ", source, symbols + 48)
    require(source[64:names] == target[64:names] and not any(source[symbols:symbols+24]) and
            unpack_from("<IBBHQQ", source, symbols+24) == (0, 3, 0, 1, 0, 0) and
            (index, info, other, section) == (1, 18, 0, 1) and extent and entry + extent == size,
            "unexpected kernel code, symbols or entry point")
    require(source[names:original] == b"\0f0\0\0.text\0.symtab\0.strtab\0.shstrtab\0.note.GNU-stack\0.rela.text\0"
            and target[names:names+len(label)+51] ==
            b"\0" + label + b"\0\0.symtab\0.strtab\0.shstrtab\0.text\0.note.GNU-stack\0"
            and not any(target[names+len(label)+51:compact]), "invalid export strings or padding")
    return dict(raw_sha256=sha256(source).hexdigest(), object_sha256=sha256(target).hexdigest(),
                text_sha256=sha256(source[64:end]).hexdigest(), text_bytes=size,
                symbol=symbol, offset=entry, symbol_bytes=extent)


def compile_writer(directory, compiler):
    compiler = compiler.resolve(strict=True)
    source = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(source).hexdigest() == SOURCE_SHA, "ET_REL compiler or source")
    raw = run(compiler, cwd=directory, input=source, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and
            raw == run(compiler, cwd=directory, input=source, env={"PATH": ""}) and
            digest(compiler) == COMPILER and source == SOURCE.read_bytes(), "unstable ET_REL writer")
    obj = directory / (STEM + ".o")
    obj.write_bytes(raw)
    lib = obj.with_suffix(".so")
    host.link(obj, lib, compiler=compiler)
    writer = getattr(C.CDLL(str(lib.resolve(strict=True))), SYMBOL)
    writer.argtypes = [C.c_void_p, C.c_size_t] * 3
    writer.restype = C.c_int64
    return writer


def emit(writer, source, symbol, fill):
    label = symbol.encode("ascii")
    require(656 <= len(source) <= LIMIT, "invalid kernel export length")
    bound = len(source) + 64
    output = C.create_string_buffer(bytes([fill]) * (bound+1), bound+1)
    length = writer(source, len(source), label, len(label), output, bound)
    require(584 <= length < bound and output.raw[length:] == bytes([fill]) * (bound+1-length),
            "kernel export refusal or overrun")
    return output.raw[:length]


def rename(writer, raw, obj, symbol):
    require(symbol in EXPORTS.get(obj.stem, ()) and raw == obj.with_suffix(".raw.o"),
            "wrong export stem or symbol")
    data = raw.read_bytes()
    target = emit(writer, data, symbol, 0x1d)
    require(data == raw.read_bytes() and target == emit(writer, data, symbol, 0xef),
            "unstable kernel export")
    verify_pair(data, target, symbol)
    obj.write_bytes(target)


def inventory(directory):
    results = {}
    for raw in sorted(directory.glob("*.raw.o")):
        stem = raw.name.removesuffix(".raw.o")
        require(stem in EXPORTS, "unrecognized kernel export")
        target = (directory / (stem + ".o")).read_bytes()
        matches = [symbol for symbol in EXPORTS[stem] if b"\0" + symbol.encode() + b"\0" in target]
        require(len(matches) == 1, "ambiguous kernel export")
        results[stem] = verify_pair(raw.read_bytes(), target, matches[0])
    require("boot-observe" in results, "no HIA boot observer export")
    return results


def metadata(directory):
    require(digest(SOURCE) == SOURCE_SHA, "kernel export source")
    writer = host.verify(STEM, (directory / (STEM + ".o")).read_bytes(), (directory / (STEM + ".so")).read_bytes())
    return dict(writer=writer, source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, objects=inventory(directory))


def verify(directory, report):
    active = "native_exports" in report
    require(all((directory / (STEM + suffix)).is_file() == active for suffix in (".o", ".so")),
            "export writer inventory")
    if active:
        require("native_constructors" in report and "multiboot_elf32" in report and
                report["native_exports"] == metadata(directory), "kernel export evidence")
