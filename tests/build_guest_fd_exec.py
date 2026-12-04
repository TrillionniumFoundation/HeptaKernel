#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind native HIA FD operations and ELF materialization into real CPL3 images."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_pwrite import LOCK, OBJECTS, run

SUBJECTS = (
    ("src/vfs_fd_fcntl.hepta", "f0", "gfdexec_native_f0"),
    ("src/vfs_fd_table_ops.hepta", "f0", "gfdexec_table_f0"),
    ("src/vfs_fd_exec_close.hepta", "f0", "gfdexec_exec_close_f0"),
    ("src/vfs_fd_route.hepta", "f0", "gfdexec_route_f0"),
    ("src/vfs_ram_file.hepta", "f0", "gfdexec_io_f0"),
    ("src/x86_guest_read_admit.hepta", "guest_read_admit", "gfdexec_read_admit"),
    ("src/x86_guest_read_checked_copy.hepta", "f0", "gfdexec_checked_copy_f0"),
    ("src/elf64_load_segments.hepta", "f0", "gfdexec_elf_layout_f0"),
    ("src/elf64_page_plan.hepta", "f0", "gfdexec_elf_plan_f0"),
    ("src/elf64_page_fill.hepta", "f0", "gfdexec_elf_fill_f0"),
)
CONTROLS = {
    "dup3-cloexec": ("gfdexec_table_f0",
        b"select(dup3_flags_clo,dup3_flags_one,dup3_flags_zero)",
        b"select(dup3_flags_clo,dup3_flags_zero,dup3_flags_zero)"),
    "close-flags": ("gfdexec_table_f0",
        b"branch close_capacity_available commit(close_capacity_r,close_capacity_t,close_capacity_fd,close_capacity_n,close_capacity_generation,close_capacity_zero,close_capacity_zero,close_capacity_zero,close_capacity_zero)",
        b'close_flags_one:u64 = const() {"value":1}\n  branch close_capacity_available commit(close_capacity_r,close_capacity_t,close_capacity_fd,close_capacity_n,close_capacity_generation,close_capacity_zero,close_capacity_zero,close_flags_one,close_capacity_zero)'),
    "skip-close": ("gfdexec_exec_close_f0",
        b"bool.and(commit_inspect_live,commit_inspect_chosen)",
        b"compare.ne(commit_inspect_index,commit_inspect_index)"),
    "wrong-release": ("gfdexec_exec_close_f0",
        b"call(commit_r,commit_objectoff,commit_object)",
        b"call(commit_r,commit_objectoff,commit_index)"),
    "copy-noop": ("gfdexec_checked_copy_f0",
        b'  _ = buffer.store(destination2,dest_offset,byte_value)\n', b""),
}
BRIDGES = {"omit-sweep": "OMIT_SWEEP", "return-old": "RETURN_OLD",
           "late-tag": "LATE_TAG", "short-reply": "SHORT_REPLY",
           "wrong-survivor": "WRONG_SURVIVOR", "omit-r12-restore": "OMIT_R12"}
CASES = ("ok", *CONTROLS, "fill-noop", *BRIDGES)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def symbols(path):
    result = {}
    for row in subprocess.check_output(["nm", "--defined-only", path]).splitlines():
        parts = row.split()
        if len(parts) == 3:
            result[parts[2].decode()] = int(parts[0], 16)
    return result


def text_section(path):
    """Read exact section bytes and VMA from the file, not disassembly text."""
    for row in subprocess.check_output(["objdump", "-h", path]).splitlines():
        parts = row.split()
        if len(parts) >= 6 and parts[1] == b".text":
            size, address, offset = (int(parts[i], 16) for i in (2, 3, 5))
            data = Path(path).read_bytes()[offset:offset + size]
            if len(data) != size:
                raise SystemExit(f"truncated .text section: {path}")
            return address, data
    raise SystemExit(f"missing .text section: {path}")


def compile_object(compiler, name, source, original, alias):
    raw = Path("build", f"guest-fd-exec-{name}-raw.o")
    first = subprocess.check_output([compiler], input=source, env={"PATH": ""}, timeout=10)
    second = subprocess.check_output([compiler], input=source, env={"PATH": ""}, timeout=10)
    if not first or first != second:
        raise SystemExit(f"nonreproducible native object: {name}")
    raw.write_bytes(first)
    if subprocess.check_output(["nm", "-u", raw]).strip():
        raise SystemExit(f"undefined native symbols: {name}")
    entry = original or "f0"
    output = raw
    if alias:
        output = Path("build", f"guest-fd-exec-{name}.o")
        run("objcopy", "--redefine-sym", f"{entry}={alias}", raw, output)
    text_vma, native = text_section(raw)
    if native != text_section(output)[1]:
        raise SystemExit(f"symbol rename changed native bytes: {name}")
    return output, {
        "object": str(output), "source_sha256": sha(source),
        "object_sha256": sha(output.read_bytes()), "native_text_sha256": sha(native),
        "native_text_size": len(native), "symbol": alias or entry,
        "entry_offset": symbols(raw)[entry] - text_vma,
        "empty_path_identical_compiles": 2,
    }


def verify_linked(elf, image, objects):
    table = symbols(elf)
    elf_vma, elf_text = text_section(elf)
    image_vma, image_text = text_section(image)
    if (elf_vma, elf_text) != (image_vma, image_text):
        raise SystemExit(f"Multiboot wrapping changed machine code: {image}")
    for meta in objects.values():
        native = text_section(meta["object"])[1]
        start = table[meta["symbol"]] - meta["entry_offset"] - elf_vma
        if start < 0 or elf_text[start:start + len(native)] != native:
            raise SystemExit(f"linked native bytes differ: {elf} {meta['symbol']}")
    sites = sorted(name for name in table if name.startswith("gfx_site_"))
    if len(sites) != 25:
        raise SystemExit(f"wrong stage-A syscall count: {elf}")
    for name in sites:
        site = table[name]
        ret = table["gfx_return_" + name.removeprefix("gfx_site_")]
        if elf_text[site - elf_vma:site - elf_vma + 2] != b"\x0f\x05" or ret != site + 2:
            raise SystemExit(f"stage-A SYSCALL pair mismatch: {name}")
    offset = table["gfdexec_user_bad"] - elf_vma
    if elf_text[offset:offset + 2] != b"\x0f\x0b":
        raise SystemExit("missing stage-A UD2 observer")
    return {"native_objects_bound": len(objects), "stage_a_syscall_sites": len(sites),
            "stage_a_user_bytes": table["gfdexec_user_end"] - table["gfdexec_user_start"],
            "stage_a_bad_rip": 0x400000 + table["gfdexec_user_bad"] - table["gfdexec_user_start"]}


def build_second_elf():
    import struct
    obj, elf = Path("build/guest-fd-exec-b.o"), Path("build/guest-fd-exec-b.elf")
    run("cc", "-c", "-m64", "-nostdlib", "-fno-pie", "-o", obj, "tests/fixtures/guest_fd_exec_b.S")
    run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
        "-T", "tests/fixtures/guest_fd_exec_b.ld", "-o", elf, obj)
    data, table = elf.read_bytes(), symbols(elf)
    phoff = struct.unpack_from("<Q", data, 32)[0]
    if struct.unpack_from("<H", data, 56)[0] != 1:
        raise SystemExit("second ELF must contain exactly one actual PT_LOAD")
    kind, flags, offset, va, pa, fs, ms, align = struct.unpack_from("<IIQQQQQQ", data, phoff)
    if (kind, flags, va, pa, fs, align) != (1, 5, 0x410000, 0x410000, ms, 4096):
        raise SystemExit("second ELF load geometry differs")
    pages = (ms + 4095) // 4096
    if not 1 <= pages <= 4 or table["_start"] != va:
        raise SystemExit("second ELF escaped fixed load window")
    for phase in range(25, 36):
        site, ret = table[f"gfx_site_{phase}"], table[f"gfx_return_{phase}"]
        if data[offset + site - va:offset + site - va + 2] != b"\x0f\x05" or ret != site + 2:
            raise SystemExit("second ELF has no real SYSCALL pair")
    for name in ("gfxb_user_ok", "gfxb_user_bad"):
        if data[offset + table[name] - va:offset + table[name] - va + 2] != b"\x0f\x0b":
            raise SystemExit("second ELF has no real UD2 observer")
    defs = {"GFD_EXEC_ELF_SIZE": len(data), "GFD_EXEC_B_FILE_OFFSET": offset,
            "GFD_EXEC_B_FILE_SIZE": fs, "GFD_EXEC_B_PAGES": pages,
            "GFD_EXEC_B_OK": table["gfxb_user_ok"], "GFD_EXEC_B_BAD": table["gfxb_user_bad"]}
    Path("build/guest-fd-exec-b-defines.inc").write_text("".join(f"#define {k} {v}\n" for k,v in defs.items()))
    Path("build/guest-fd-exec-b-returns.inc").write_text("".join(f"    .quad {table[f'gfx_return_{i}']}\n" for i in range(25,36)))
    return {"elf": str(elf), "sha256": sha(data), "file_offset": offset, "file_size": fs,
            "entry": va, "pages": pages, "syscall_sites": 11,
            "user_ok_rip": table["gfxb_user_ok"], "user_bad_rip": table["gfxb_user_bad"]}


def main(compiler):
    compiler = str(Path(compiler).resolve())
    os.chdir(Path(__file__).resolve().parents[1])
    if sha(Path(compiler).read_bytes()) != LOCK:
        raise SystemExit("wrong pinned HIA compiler identity")
    Path("build").mkdir(exist_ok=True)
    run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
    second_elf = build_second_elf()
    objects, sources, metadata = {}, {}, {}
    for src, original, alias in (*OBJECTS[:-2], *SUBJECTS):
        name = alias or Path(src).stem
        source = Path(src).read_bytes()
        obj, meta = compile_object(compiler, name, source, original, alias)
        meta["source"] = src
        objects[name], sources[name], metadata[name] = obj, source, meta
    variants = {}
    for case, (name, old, new) in CONTROLS.items():
        source = sources[name]
        if source.count(old) != 1:
            raise SystemExit(f"lost unique mutation anchor: {case}")
        changed = source.replace(old, new)
        control_source = Path("build", f"guest-fd-exec-{case}.hepta")
        control_source.write_bytes(changed)
        obj, meta = compile_object(compiler, case, changed, "f0", name)
        meta["source"] = str(control_source)
        if meta["native_text_sha256"] == metadata[name]["native_text_sha256"]:
            raise SystemExit(f"control did not change machine code: {case}")
        variants[case] = (name, obj, meta)
    source = Path("tests/negative/elf64_page_fill_noop.hepta").read_bytes()
    name = "gfdexec_elf_fill_f0"
    obj, meta = compile_object(compiler, "fill-noop", source, "f0", name)
    meta["source"] = "tests/negative/elf64_page_fill_noop.hepta"
    variants["fill-noop"] = (name, obj, meta)
    report = {"compiler_sha256": LOCK, "scope": "bounded native FD operations and CLOEXEC across distinct CPL3 ELF entry", "second_elf": second_elf,
              "full_linux_acceptance": "HOLD", "cases": {}}
    for case in CASES:
        linked, records = dict(objects), dict(metadata)
        if case in variants:
            name, obj, meta = variants[case]
            linked[name], records[name] = obj, meta
        boot = Path("build", f"guest-fd-exec-{case}-boot.o")
        elf = Path("build", f"guest-fd-exec-{case}.elf")
        image = Path("build", f"guest-fd-exec-{case}-multiboot.elf")
        flags = ["-DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1", "-DHEPTAKERNEL_TEST_SYSCALL_GUEST_FD_EXEC=1"]
        if case in BRIDGES:
            flags.append("-DHEPTAKERNEL_TEST_GFD_EXEC_" + BRIDGES[case] + "=1")
        run("cc", *flags, "-c", "-m64", "-nostdlib", "-fno-pie", "-o", boot, "arch/x86_64/boot.S")
        run("ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
            "-T", "arch/x86_64/linker.ld", "-o", elf, boot, *linked.values())
        if subprocess.check_output(["nm", "-u", elf]).strip():
            raise SystemExit(f"undefined linked symbols: {case}")
        run("objcopy", "-O", "elf32-i386", elf, image)
        bound = verify_linked(elf, image, records)
        report["cases"][case] = {"image": str(image), "image_sha256": sha(image.read_bytes()),
                                  "elf": str(elf), "elf_sha256": sha(elf.read_bytes()),
                                  "objects": records, **bound}
        print(f"{case}: {bound['native_objects_bound']} native objects byte-bound; "
              f"{bound['stage_a_syscall_sites']} + {second_elf['syscall_sites']} genuine SYSCALL sites; {sha(image.read_bytes())}")
    report["inputs"] = {str(p): sha(p.read_bytes()) for p in (
        Path("arch/x86_64/boot.S"), Path("arch/x86_64/vfs_guest_fd_exec.inc.S"),
        Path("arch/x86_64/linker.ld"), Path(__file__), Path("tests/boot-cases.json"),
        Path("tests/test_guest_fd_exec.py"), Path("arch/x86_64/vfs_guest_fd_exec_user.inc.S"),
        Path("tests/fixtures/guest_fd_exec_b.S"), Path("tests/fixtures/guest_fd_exec_b.ld"),
        Path("build/guest-fd-exec-b.elf"), Path("build/guest-fd-exec-b-defines.inc"),
        Path("build/guest-fd-exec-b-returns.inc"),
    )}
    Path("build/guest-fd-exec-build-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
