# SPDX-License-Identifier: GPL-2.0-only
"""Verify the HIA i386 entry object, its seven fixups and resolved bytes."""
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run
from hia_link_scalar_support import elf

SOURCE = ROOT / "src/disk_init_start32.hepta"
SOURCE_SHA = "c7a4a9a24b39950b2e93571f880b6ff957114af9624775fd59c5fa36a61d861c"
LOCK = ROOT / "compatibility/hia-start32/toolchain-lock.json"
LOCK_SHA = "b30e0c1a133bfe7ad7972e1c140e323a69fc4d06eddae122388be56cebe481fa"
COMPILER = "67e2ba3bf51f7011b61883278a88c426904f0ff2e7e0d70ce9e3b13b839b7bef"
OBJECT = "28854757302c4e9580788a1b2d3d1ef2cadf02abcbfb1383313e49ae22ce667b"
TEXT = "e885d12c4d23710a843d53448316636cb29c240e70f3c8b44b1add115ebf8595"
ABI = ".hia.Babi"
ENTRY = "_start"
EXTENT = 96
LOCAL = {"protected32": 27, "boot_tables_ready": 42, "boot_transfer_site": 89}
EXTERNAL = ("boot_request", "gdt_ptr", "boot_top", "pml4", "native_disk_init_bootflow")
# Offsets point to the four-byte address, not the instruction opcode.
RELOCATIONS = ((3, 5, 0), (9, 5, 8), (16, 6, 0), (21, 1, 0), (38, 7, 0), (57, 8, 0), (90, 9, 0))
CONTRACT = struct.pack("<8s7Q", b"HIAS3201", 36, EXTENT, *LOCAL.values(), len(RELOCATIONS), 24)


def source_paths():
    return {Path(__file__).resolve(), SOURCE, LOCK}


def inspect_object(raw):
    require(sha256(raw).hexdigest() == OBJECT and struct.unpack_from("<HH", raw, 16) == (1, 62),
            "changed or non-relocatable startup object")
    parsed = elf(raw)
    sections = parsed["sections"]
    require(tuple(sections) == ("", ".text.boot", ".symtab", ".strtab", ".shstrtab",
                                ".note.GNU-stack", ".rela.text.boot", ABI),
            "startup section inventory changed")
    code, meta = sections[".text.boot"], sections[ABI]
    require((code["type"], code["flags"], code["alignment"], code["size"]) == (1, 6, 16, EXTENT)
            and sha256(code["data"]).hexdigest() == TEXT and
            (meta["type"], meta["flags"], meta["alignment"], meta["data"]) == (1, 0, 8, CONTRACT),
            "startup section flags, bytes or metadata changed")
    rows = parsed["records"]
    expected = [("", 0, 0, 0, 0), *((name, 0, 1, pos, 0) for name, pos in LOCAL.items()),
                (ENTRY, 18, 1, 0, EXTENT), *((name, 16, 0, 0, 0) for name in EXTERNAL)]
    require(sections[".symtab"]["info"] == 4 and sections[".symtab"]["link"] == 3 and
            [(row["name"], row["info"], row["section"], row["value"], row["size"]) for row in rows] == expected
            and not any(row["other"] for row in rows), "startup symbol binding differs")
    reloc = sections[".rela.text.boot"]
    require((reloc["type"], reloc["link"], reloc["info"], reloc["stride"]) == (4, 2, 1, 24) and
            reloc["size"] == len(RELOCATIONS) * 24, "startup relocation table changed")
    edges = []
    for (at, target, addend), triple in zip(RELOCATIONS, struct.iter_unpack("<QQq", reloc["data"]), strict=True):
        require(triple == (at, target << 32 | 10, addend) and code["data"][at:at+4] == bytes(4),
                "startup relocation changed")
        edges.append(dict(offset=at, symbol=rows[target]["name"], addend=addend))
    return code["data"], edges


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA and digest(LOCK) == LOCK_SHA,
            "wrong startup inputs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    inspect_object(raw)
    require(raw == run(compiler, input=data, cwd=output, env={"PATH": ""}) and
            digest(compiler) == COMPILER and digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA,
            "unstable startup compiler or inputs")
    obj = output / "start32.o"
    obj.write_bytes(raw)
    return obj


def relocate(raw, s):
    text, edges = inspect_object(raw)
    require(all(s[name] == s[ENTRY] + offset for name, offset in LOCAL.items()),
            "local startup symbols moved")
    code = bytearray(text)
    for edge in edges:
        address = s[edge["symbol"]] + edge["addend"]
        require(0 < address < 1 << 32, "startup address out of range")
        struct.pack_into("<I", code, edge["offset"], address)
    return bytes(code)


def compose(assembly):
    begin, end = ".code32\n", ".code64\n"
    require(assembly.count(begin) == assembly.count(end) == 1, "unexpected bootstrap mode boundaries")
    first, last = assembly.index(begin), assembly.index(end) + len(end)
    require(sha256(assembly[first:last].encode()).hexdigest() ==
            "ebe88102946c688153381410a58d1db424e31407fa78708365dbcdfea4aa0dc2",
            "protected-mode parent changed")
    # These three records previously had only local references. The
    # separately compiled entry needs their addresses resolved by ld.
    return assembly[:first] + ".global boot_request,gdt_ptr,pml4\n" + assembly[last:]


def bind(image, s):
    import check_disk_init_boot_stack as stack
    import bootflow_contract as boot
    import check_disk_init_fault_stack as binding
    required = {ENTRY, *EXTERNAL, *LOCAL, "boot_flow_end", "trap_0"}
    require(ABI in image["sections"] and required <= set(image["symbols"]) and required <= set(s)
            and boot.rooted(s) and s[ENTRY] == image["entry"] == image["sections"][".text"]["address"]
            and s[ENTRY] + EXTENT == s["boot_flow_end"] == s["trap_0"],
            "direct i386 entry or size changed")
    for name in required:
        row = image["symbols"][name]
        section = {"gdt_ptr": ".rodata", "boot_request": ".data", "pml4": ".data",
                   "boot_top": ".bss"}.get(name, ".text")
        require(row["value"] == s[name] and row["section"] == image["sections"][section]["index"],
                "startup symbol layout changed")
        if name in LOCAL:
            require(row["info"] == 0 and row["size"] == 0 and s[name] == s[ENTRY] + LOCAL[name],
                    "local startup label changed")
        if name == ENTRY:
            require(row["info"] == 18 and row["size"] == EXTENT, "startup export differs")
        if name in EXTERNAL:
            require(row["info"] >> 4 == 1, "startup target lacks global binding")
    meta = image["sections"][ABI]
    require((meta["type"], meta["flags"], meta["alignment"], meta["data"]) == (1, 0, 8, CONTRACT),
            "linked startup ABI differs")
    loaded = binding.section_bytes(image, s[ENTRY], EXTENT)
    require(loaded == stack.bootstrap_prefix(s, bootstrap=True), "startup bytes changed")
    return loaded


def verify(images, s, raw):
    resolved = relocate(raw, s)
    require(len(images) == 2 and {image["bits"] for image in images} == {32, 64} and
            all(bind(image, s) == resolved for image in images),
            "loaded startup disagrees with the compiled object")
    return sha256(resolved).hexdigest()


def layout_object(output, s, *, bank=False):
    # The remaining layout file contributes generated trap bytes only.
    # In particular it may contain no startup symbol, instruction prefix
    # or executable section with relocations.
    import disk_init_trap_direct as direct
    data = (output / "trap-stubs.bin").read_bytes()
    direct.verify(data, s[direct.MARKER], s[direct.STOP])
    obj = elf((output / "runtime.o").read_bytes())
    executable = [row for row in obj["sections"].values() if row["flags"] & 4 and row["size"]]
    if bank:
        import disk_init_trapbank as vectors
        require(not executable and not {ENTRY, *LOCAL, *vectors.LABELS}.intersection(obj["symbols"]),
                "layout object still contributes executable bytes or entry labels")
        return
    require(len(executable) == 1 and executable[0]["name"] == ".text.boot" and
            executable[0]["data"] == data[:direct.CODE]
            and not {ENTRY, *LOCAL}.intersection(obj["symbols"]) and
            not any(section["type"] in (4, 9) and section["info"] == executable[0]["index"]
                    for section in obj["sections"].values()), "unexpected code in startup layout object")


def metadata(output, images, s):
    raw = (output / "start32.o").read_bytes()
    require(digest(SOURCE) == SOURCE_SHA and digest(LOCK) == LOCK_SHA, "startup inputs differ")
    import disk_init_trapbank as vectors
    bank = vectors.ABI in images[0]["sections"]
    require(all((vectors.ABI in image["sections"]) == bank for image in images), "mixed vector ABI")
    layout_object(output, s, bank=bank)
    resolved = verify(images, s, raw)
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, object_sha256=OBJECT,
                entry=s[ENTRY], entry_bytes=EXTENT, resolved_sha256=resolved, relocation_type="R_X86_64_32",
                relocations=inspect_object(raw)[1], metadata_sha256=sha256(CONTRACT).hexdigest(),
                bootstrap_stack_accesses=0, handwritten_boot_instructions=0)
