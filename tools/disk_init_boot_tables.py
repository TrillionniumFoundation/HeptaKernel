# SPDX-License-Identifier: GPL-2.0-only
"""Construct the initial supervisor mapping before the i386 Multiboot entry executes."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct

from disk_init_boot_observe import ROOT, digest, require, run

SOURCE = ROOT / "src/disk_init_boot_tables.hepta"
SOURCE_SHA = "a35c49f2f7238aae4ae4f6ab3f99f0817cf2580baa7d9675582a4547623af271"
COMPILER = "f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07"
OBJECT = "be84b2f5a1f38100a0f992f931df7faf00fa5c02d0fc7110dd8f5798b9e1b1ee"
TABLE_SHA = "5fbd3d644656d62f7ccb38900f31c9e47976bfb759f2784dde3fdefc912f439e"
SYMBOL = "native_disk_init_boot_tables"
MARKER = "boot_tables_ready"
BASE = 0x41F000
EXTENT = 3 * 4096
ROOTS = ("pml4", "pdpt", "kernel_pd", "copy_pt", "user_pd", "user_pt")


def source_paths():
    return {Path(__file__).resolve(), SOURCE}


def check_tables(data):
    require(len(data) == EXTENT, "incomplete boot page tables")
    pml4, pdpt, directory = (struct.unpack_from("<512Q", data, page * 4096) for page in range(3))
    require(pml4[0] == 0x420007 and pml4[256] == 0x420003 and
            not any(pml4[1:256] + pml4[257:]), "PML4 identity or supervisor alias changed")
    require(pdpt[0] == 0x421007 and not any(pdpt[1:]), "bootstrap PDPT changed")
    require(all(word == i * 0x200000 + 0x83 for i, word in enumerate(directory)),
            "non-supervisor or missing 2 MiB identity mapping")
    require(sha256(data).hexdigest() == TABLE_SHA, "boot table digest differs")


def materialize(output, compiler, *, native=False):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA,
            "wrong boot table inputs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == COMPILER and data == SOURCE.read_bytes(), "boot table compilation changed")
    obj = output / "boot-tables.o"
    obj.write_bytes(raw)
    lib = output / "boot-tables.so"
    if native:
        import disk_init_native_constructors as host
        host.link(obj, lib, compiler=compiler)
    else:
        run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t, C.c_uint64]
    fn.restype = C.c_uint64
    # Different poisons ensure that every reserved bit comes from HIA.
    for initial in (0x5a, 0xa5):
        pages = C.create_string_buffer(bytes([initial]) * EXTENT, EXTENT)
        require(fn(pages, EXTENT, BASE) == EXTENT, "boot table constructor refused")
        check_tables(pages.raw)
    (output / "boot-tables.bin").write_bytes(pages.raw)
    return fn


def metadata(output):
    require(digest(output / "boot-tables.o") == OBJECT and digest(SOURCE) == SOURCE_SHA,
            "boot table generator changed")
    check_tables((output / "boot-tables.bin").read_bytes())
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, object_sha256=OBJECT,
                data_sha256=TABLE_SHA, physical_base=BASE, file_bytes=EXTENT, huge_pages=512,
                native_build_time_generation=True, guest_generator_linked=False)


def compose(assembly):
    loop = """    movl $pdpt,%eax
    orl $7,%eax
    movl %eax,pml4
    andl $~4,%eax
    movl %eax,pml4+256*8
    movl $kernel_pd,%eax
    orl $7,%eax
    movl %eax,pdpt
    movl $kernel_pd,%edi
    movl $0x83,%eax
    movl $512,%ecx
1:  movl %eax,(%edi)
    addl $0x200000,%eax
    addl $8,%edi
    loop 1b
    /* Only the supervisor identity map exists until HIA memory admission
     * and late user-page publication. The three leaf-table pages are zero. */
"""
    zero = """.section .bss,"aw",@nobits
.balign 4096
pml4: .skip 4096
pdpt: .skip 4096
kernel_pd: .skip 4096
copy_pt: .skip 4096"""
    require(assembly.count(loop) == assembly.count(zero) == 1, "unexpected protected-mode constructor")
    initialized = """.balign 4096
pml4: .incbin "boot-tables.bin",0,4096
pdpt: .incbin "boot-tables.bin",4096,4096
kernel_pd: .incbin "boot-tables.bin",8192,4096
.section .bss,"aw",@nobits
.balign 4096
copy_pt: .skip 4096"""
    return assembly.replace(loop, "boot_tables_ready:\n").replace(zero, initialized)


def bind(image, symbols):
    data = image["sections"][".data"]
    bss = image["sections"][".bss"]
    text = image["sections"][".text"]
    require(SYMBOL not in image["symbols"] and symbols[MARKER] == symbols["protected32"] + 15 and
            image["symbols"][MARKER]["value"] == symbols[MARKER] and
            image["symbols"][MARKER]["section"] == text["index"], "unexpected 32-bit table entry")
    require((data["address"], data["size"], data["type"], data["flags"]) == (0x400000, 0x22000, 1, 3) and
            (bss["address"], bss["type"], bss["flags"]) == (BASE + EXTENT, 8, 3) and
            bss["size"] >= EXTENT and bss["address"] + bss["size"] == symbols["__kernel_end"],
            "initialized or zero-fill table geometry changed")
    loads = [row for row in image["segments"] if row["type"] == 1 and row["flags"] & 2]
    require(len(loads) == 1, "expected one writable load segment")
    load = loads[0]
    require(load["address"] == load["physical"] == data["address"] and load["offset"] == data["offset"] and
            load["flags"] == 6 and load["file_bytes"] == data["size"] and
            load["memory_bytes"] == data["size"] + bss["size"], "table load segment differs")
    for i, name in enumerate(ROOTS):
        symbol = image["symbols"][name]
        section = data if i < 3 else bss
        require(symbol["value"] == symbols[name] == BASE + i * 4096 and symbol["section"] == section["index"],
                "boot table moved")
    check_tables(data["data"][-EXTENT:])
