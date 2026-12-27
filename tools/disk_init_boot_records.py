# SPDX-License-Identifier: GPL-2.0-only
"""Bind HIA-generated Multiboot, descriptor, vector and user-context records to the linked image."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct

import disk_init_native_callback as native_callback
from disk_init_boot_observe import ROOT, digest, require, run
import disk_init_boot_tables as tables

SOURCE = ROOT / "src/disk_init_boot_records.hepta"
SOURCE_SHA = "2b1ead55018afd6adb1870cf2e9ec1100bb901bec00b63df171a70a21f8402f1"
OBJECT = "198a639743dda67036609ab78958c190c9d4bdc08d2391a10cfb220da6d80688"
SYMBOL = "native_disk_init_boot_records"
EXTENT = 2352
NAMES = ("__kernel_start", "__kernel_end", "gdt", "idt", "tss", "fault_stack", "fault_top",
         "irq_stack", "irq_top", "syscall_callback", "syscall_stack", "syscall_top", "user_context",
         "native_disk_init_timer_irq", "irq_state", "idt_ptr", "native_disk_init_irq_user")
VECTORS = tuple("trap_" + str(i) for i in range(256))
LINK_BYTES = 8 * (len(NAMES) + len(VECTORS))
SPAN_SHA = ("64cc730acb3bfcf6e69621e584edd9e7ea0738df1bd38094dbc6919cc4dbfa2f",
            "41df73f8a40bf50c2a24558cfeae9f7fb992b2f9c34490ca9eaf2e9e12e3b6b0")


def source_paths():
    return native_callback.source_paths() | {Path(__file__).resolve(), SOURCE}


def compose(assembly):
    start, end = "gdt_ptr:", "import_request:"
    header = ".long 0x1badb002,3,-(0x1badb002+3)"
    gdt = """gdt:
    .quad 0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff
    .quad 0,0,0,0x00cff2000000ffff,0x00affa000000ffff
.balign 16
boot_request: .quad 0,0,__kernel_start,__kernel_end"""
    require(all(assembly.count(label) == 1 for label in (start, end, header, gdt)),
            "boot record anchors changed")
    a, b = assembly.index(start), assembly.index(end)
    idtr = "descriptor_idtr_address:" in assembly
    require(sha256(assembly[a:b].encode()).hexdigest() == SPAN_SHA[int(idtr)], "descriptor inputs changed")
    body = """gdt_ptr: .incbin "boot-records.bin",84,10
.balign 16
idt_ptr: .incbin "boot-records.bin",94,10
.balign 8
descriptor_request: .incbin "boot-records.bin",104,80
trap_table: .incbin "boot-records.bin",184,2048
.balign 8
"""
    if idtr:
        body += 'descriptor_idtr_address: .incbin "boot-records.bin",2232,8\n'
    body += 'user_context_request: .incbin "boot-records.bin",2240,80\n'
    assembly = (assembly[:a] + body + assembly[b:]).replace(header, '.incbin "boot-records.bin",0,12')
    return assembly.replace(gdt, """gdt: .incbin "boot-records.bin",12,72
.balign 16
boot_request: .incbin "boot-records.bin",2320,32""")


def compile_owner(output, compiler):
    compiler = compiler.resolve(strict=True)
    source = SOURCE.read_bytes()
    require(digest(compiler) == tables.COMPILER and sha256(source).hexdigest() == SOURCE_SHA,
            "boot record inputs differ")
    raw = run(compiler, input=source, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=source, cwd=output, env={"PATH": ""})
            and digest(compiler) == tables.COMPILER and source == SOURCE.read_bytes(), "unstable boot record build")
    obj = output / "boot-records.o"
    obj.write_bytes(raw)
    lib = output / "boot-records.so"
    run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    fn.restype = C.c_uint64
    return fn


def layout(s):
    names = native_callback.names(s, NAMES)
    require(all(name in s for name in names + VECTORS), "missing record link")
    return struct.pack("<273Q", *(s[k] for k in names + VECTORS))


def expected(s):
    # Independent encoding of the original bootstrap ABI.
    k, end = s["__kernel_start"], s["__kernel_end"]
    magic = 0x1badb002
    header = struct.pack("<III", magic, 3, -(magic + 3) & 0xffffffff)
    gdt = struct.pack("<9Q", 0, 0x00cf9a000000ffff, 0x00cf92000000ffff, 0x00af9a000000ffff,
                      0, 0, 0, 0x00cff2000000ffff, 0x00affa000000ffff)
    pointers = struct.pack("<HQHQ", 71, s["gdt"], 4095, s["idt"])
    descriptor = struct.pack("<10Q", 2, k, end, s["gdt"], s["idt"], s["tss"], s["fault_stack"],
                             s["fault_top"], s["irq_stack"], s["irq_top"])
    addresses = [s[name] for name in VECTORS]
    addresses[32] = s["native_disk_init_irq_user"]
    vectors = struct.pack("<256Q", *addresses)
    context = struct.pack("<11Q", s["idt_ptr"], 2, k, end, s[native_callback.name(s)], s["syscall_stack"],
                          s["syscall_top"], s["user_context"], 0, s["native_disk_init_timer_irq"], s["irq_state"])
    return header + gdt + pointers + descriptor + vectors + context + struct.pack("<4Q", 0, 0, k, end)


def materialize(output, compiler, preliminary, *, native=False):
    symbols = {k: row["value"] for k, row in preliminary["symbols"].items()}
    require(not native or native_callback.direct(symbols), "native constructor requires a native callback")
    fn = (native_callback.compile_owner(output, compiler, native_callback.RECORDS, native=native)
          if native_callback.direct(symbols) else compile_owner(output, compiler))
    links = layout(symbols)
    source = C.create_string_buffer(links, len(links))
    for poison in (0x55, 0xaa):
        result = C.create_string_buffer(bytes([poison]) * EXTENT, EXTENT)
        require(fn(source, LINK_BYTES, result, EXTENT) == EXTENT and source.raw == links and
                result.raw == expected(symbols), "HIA record construction differs")
    (output / "boot-record-links.bin").write_bytes(links)
    (output / "boot-records.bin").write_bytes(result.raw)


def metadata(output, symbols):
    data = (output / "boot-records.bin").read_bytes()
    links = (output / "boot-record-links.bin").read_bytes()
    source_hash, object_hash = (native_callback.verify(output, native_callback.RECORDS)
                                if native_callback.direct(symbols) else (SOURCE_SHA, OBJECT))
    require(data == expected(symbols) and links == layout(symbols) and
            digest(output / "boot-records.o") == object_hash and digest(SOURCE) == SOURCE_SHA,
            "record generator or final link differs")
    return dict(source_sha256=source_hash, compiler_sha256=tables.COMPILER, object_sha256=object_hash,
                data_sha256=sha256(data).hexdigest(), links_sha256=sha256(links).hexdigest(),
                records_bytes=EXTENT, vectors=256, irq_vector=32, native_build_time_generation=True,
                idtr_address_linked="descriptor_idtr_address" in symbols, guest_generator_linked=False)


def bind(image, s):
    require(SYMBOL not in image["symbols"], "unexpected record constructor in guest")
    wanted = expected(s)
    require(image["sections"][".multiboot"]["address"] == s["__kernel_start"] == 0x100000 and
            image["sections"][".multiboot"]["data"] == wanted[:12], "Multiboot header differs")
    for name in native_callback.names(s, NAMES) + VECTORS:
        require(image["symbols"][name]["value"] == s[name], "record link differs")
    for name in VECTORS + ("native_disk_init_timer_irq", "native_disk_init_irq_user", native_callback.name(s)):
        require(image["symbols"][name]["section"] == image["sections"][".text"]["index"],
                "non-text boot vector")
    fields = [(".data", "gdt", 12, 72), (".rodata", "gdt_ptr", 84, 10),
              (".rodata", "idt_ptr", 94, 10), (".rodata", "descriptor_request", 104, 80),
              (".rodata", "trap_table", 184, 2048), (".rodata", "user_context_request", 2240, 80),
              (".data", "boot_request", 2320, 32)]
    require(("descriptor_idtr_address" in s) == ("descriptor_idtr_address" in image["symbols"]),
            "partial IDTR record")
    if "descriptor_idtr_address" in s:
        fields.append((".rodata", "descriptor_idtr_address", 2232, 8))
    for section_name, name, offset, extent in fields:
        section = image["sections"][section_name]
        start = s[name] - section["address"]
        actual = image["symbols"][name]
        require(actual["section"] == section["index"] and actual["value"] == s[name] and
                0 <= start <= len(section["data"]) - extent and
                section["data"][start:start + extent] == wanted[offset:offset + extent],
                f"linked {name} differs from HIA")
    return sha256(wanted).hexdigest()
