# SPDX-License-Identifier: GPL-2.0-only
"""Bind HIA-generated trap vectors directly to the native IST1 gate."""
import ctypes as C
from hashlib import sha256
from pathlib import Path
import struct

import check_disk_init_fault_stack as fault
import disk_init_trap_stubs as previous
from disk_init_boot_observe import ROOT, digest, require, run
from disk_init_boot_records import VECTORS
from disk_init_boot_tables import COMPILER
from faultcall_contract import SYMBOL as STOP

SOURCE = ROOT / "src/disk_init_trap_direct.hepta"
SOURCE_SHA = "d61c27cacf18b0ae11a0827f47e41f9ea85bf56c99ce40bf02e0eba778d8119a"
OBJECT = "e2b6caad511efb5a219afcbae8388a63ea9ebf9990793a3739a6ffbe668dfb9f"
SYMBOL = "native_disk_init_trap_direct"
MARKER = previous.MARKER
END = "trap_direct_end"
CODE = 2668
LINKS = struct.Struct("<2Q")
DIRECTORY = struct.Struct("<257H")
DIRECTORY_SHA = "b82efd1599911604237051651bc6c7fe9f900e3010321600c2c8392da8454505"
EXTENT = CODE + DIRECTORY.size
OBSOLETE = frozenset(("fatal_trap", "stop_transfer_site", "stop_transfer_end", "vector_id",
                      SYMBOL, previous.SYMBOL))


def source_paths():
    return {Path(__file__).resolve(), SOURCE, Path(previous.__file__).resolve()}


def compile_owner(output, compiler, *, native=False):
    compiler = compiler.resolve(strict=True)
    data = SOURCE.read_bytes()
    require(digest(compiler) == COMPILER and sha256(data).hexdigest() == SOURCE_SHA, "wrong direct trap inputs")
    raw = run(compiler, input=data, cwd=output, env={"PATH": ""})
    require(sha256(raw).hexdigest() == OBJECT and raw == run(compiler, input=data, cwd=output, env={"PATH": ""})
            and digest(compiler) == COMPILER and digest(SOURCE) == SOURCE_SHA, "direct trap build differs")
    obj, lib = output / "trap-stubs.o", output / "trap-stubs.so"
    obj.write_bytes(raw)
    if native:
        import disk_init_native_constructors as host
        host.link(obj, lib, compiler=compiler)
    else:
        run("cc", "-shared", "-nostdlib", "-Wl,-z,defs,-Bsymbolic,-z,noexecstack", obj, "-o", lib)
    fn = getattr(C.CDLL(str(lib.resolve())), SYMBOL)
    fn.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_size_t]
    fn.restype = C.c_uint64
    return fn


def offsets(data):
    require(len(data) == EXTENT and sha256(data[CODE:]).hexdigest() == DIRECTORY_SHA,
            "direct trap extent or directory changed")
    return DIRECTORY.unpack_from(data, CODE)


def verify(data, base, target):
    # All 256 entries have fixed lengths independent of the linked
    # address. Keep the branch wide even near the end of the array.
    positions = offsets(data)
    require(0x100000 <= base and base + CODE <= target < 0x400000, "invalid direct trap range")
    for vector, (start, end) in enumerate(zip(positions[:-1], positions[1:], strict=True)):
        dummy = b"" if vector in fault.ERROR_VECTORS else b"\x6a\x00"
        tag = bytes((0x6a, vector)) if vector < 128 else b"\x68" + struct.pack("<I", vector)
        branch = b"\xe9" + struct.pack("<i", target - base - end)
        require(data[start:end] == dummy + tag + branch, f"direct trap {vector} differs")
    return sha256(data).hexdigest()


def labels(data):
    return "".join(f".set {name},{MARKER}+{offset}\n"
                   for name, offset in zip(VECTORS, offsets(data)[:-1], strict=True))


def render(fn, base, target):
    links = LINKS.pack(base, target)
    prior = None
    for poison in (0x55, 0xaa):
        roots = C.create_string_buffer(links, len(links))
        buf = C.create_string_buffer(bytes([poison]) * EXTENT, EXTENT)
        require(fn(roots, len(links), buf, EXTENT) == EXTENT and roots.raw == links,
                "direct trap generation failed or changed a link")
        verify(buf.raw, base, target)
        require(prior is None or prior == buf.raw, "uninitialized direct trap bytes")
        prior = buf.raw
    return prior


def directory(output, data):
    binary = output / "trap-directory.bin"
    include = output / "trap-labels.inc"
    if binary.exists():
        return (not include.exists() and (output / "runtime.hepta").is_file() and
                (output / "trapbank.o").is_file() and binary.read_bytes() == data[CODE:])
    return include.read_bytes() == labels(data).encode()


def prepare(output, compiler, *, native=False):
    # Generate the real directory once for the preliminary link. Only
    # the fixed-width branch displacements depend on the final layout.
    fn = compile_owner(output, compiler, native=native)
    data = render(fn, 0x100000, 0x100000 + CODE)
    if native:
        (output / "trap-directory.bin").write_bytes(data[CODE:])
    else:
        (output / "trap-labels.inc").write_text(labels(data))
    (output / "trap-stubs.bin").write_bytes(bytes(CODE))
    return fn


def materialize(output, fn, layout):
    roots = layout["symbols"]
    base, target = roots[MARKER]["value"], roots[STOP]["value"]
    data = render(fn, base, target)
    require(directory(output, data) and
            roots[END]["value"] == base + CODE, "direct vector directory moved")
    (output / "trap-links.bin").write_bytes(LINKS.pack(base, target))
    (output / "trap-stubs.bin").write_bytes(data)


def compose(assembly):
    prior = f""".incbin "trap-stubs.bin",0,{previous.CODE}
fatal_trap:
stop_transfer_site:
    jmp native_disk_init_stop_start
stop_transfer_end:
"""
    require(assembly.count(prior) == 1, "unexpected shared trap transfer")
    return assembly.replace(prior, f'.incbin "trap-stubs.bin",0,{CODE}\n{END}:\n')


def payload(image, s):
    names = (MARKER, *VECTORS, END, STOP)
    section = image["sections"][".text"]["index"]
    require(not OBSOLETE.intersection(set(s) | set(image["symbols"])) and
            all(name in s and name in image["symbols"] and image["symbols"][name]["value"] == s[name] and
                image["symbols"][name]["section"] == section for name in names),
            "direct trap symbol inventory changed")
    base = s[MARKER]
    require(base == s["trap_0"] and s[END] == base + CODE and
            all(base <= s[name] < s[END] for name in VECTORS), "direct trap labels differ")
    code = fault.section_bytes(image, base, CODE)
    return code + DIRECTORY.pack(*(s[name] - base for name in (*VECTORS, END)))


def bind(image, s):
    return verify(payload(image, s), s[MARKER], s[STOP])


def bind_stubs(image, s):
    data = payload(image, s)
    base, target = s[MARKER], s[STOP]
    verify(data, base, target)
    positions = offsets(data)
    rows = []
    for vector, (start, end) in enumerate(zip(positions[:-1], positions[1:], strict=True)):
        hardware = vector in fault.ERROR_VECTORS
        rows.append(dict(vector=vector, site=base + start, end=base + end, bytes=end - start,
                         hex=data[start:end].hex(), vector_push_address=base + start + (0 if hardware else 2),
                         jump_address=base + end - 5, jump_bytes=5, target=target,
                         hardware_error_code_expected=hardware, synthetic_error_bytes=0 if hardware else 8,
                         normalized_entry_bytes=56, gpr_bytes=120, fatal_entry_stack_bytes=176,
                         actually_installed_as_fault_entry=vector != 32, architectural_or_guest_execution_credit=False))
    return rows


def metadata(output, s):
    links = LINKS.pack(s[MARKER], s[STOP])
    data = (output / "trap-stubs.bin").read_bytes()
    bound = verify(data, s[MARKER], s[STOP])
    require((output / "trap-links.bin").read_bytes() == links and
            directory(output, data) and
            digest(SOURCE) == SOURCE_SHA and digest(output / "trap-stubs.o") == OBJECT,
            "direct trap links or input files differ")
    return dict(source_sha256=SOURCE_SHA, compiler_sha256=COMPILER, object_sha256=OBJECT,
                data_sha256=bound, code_sha256=sha256(data[:CODE]).hexdigest(), code_bytes=CODE,
                directory_bytes=DIRECTORY.size, vectors=len(VECTORS), guest_generator_linked=False,
                direct_target=s[STOP], links_sha256=sha256(links).hexdigest())
