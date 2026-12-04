#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build real CPL3 fcntl images with unchanged native HIA subjects."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_pwrite import LOCK, OBJECTS, run

SUBJECTS = (
    ("src/vfs_fd_fcntl.hepta", "f0", "gfcntl_native_f0"),
    ("src/vfs_fd_route.hepta", "f0", "gfcntl_route_f0"),
    ("src/vfs_ram_file.hepta", "f0", "gfcntl_io_f0"),
    ("src/vfs_fd_lifecycle.hepta", "f0", "gfcntl_close_f0"),
)
CONTROLS = {
    "clear-cloexec": (
        "gfcntl_native_f0",
        b"select(duplicate_isclo,duplicate_one,duplicate_zero)",
        b"select(duplicate_isclo,duplicate_zero,duplicate_zero)",
    ),
    "omit-sidecar-tag": (
        "gfcntl_native_f0",
        b'  commit_kw3:u32 = call(commit_kt,commit_side,commit_next) {"function":"write_u64"}\n',
        b"",
    ),
    "wrong-ebadf": (
        "gfcntl_native_f0",
        b'bad_be:u64 = const() {"value":18446744073709551607}',
        b'bad_be:u64 = const() {"value":18446744073709551594}',
    ),
    "skip-lowest": (
        "gfcntl_native_f0",
        b'advance_one:u64 = const() {"value":1}',
        b'advance_one:u64 = const() {"value":2}',
    ),
    "cursor-not-advanced": (
        "gfcntl_io_f0",
        b"int.add.wrap(b15_pos,b15_n)", b"int.add.wrap(b15_pos,b15_pos)",
    ),
}
CASES = ("ok", *CONTROLS, "omit-r12-restore")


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
    raw = Path("build", f"guest-fcntl-{name}-raw.o")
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
        output = Path("build", f"guest-fcntl-{name}.o")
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
    sites = sorted(name for name in table if name.startswith("gfcntl_site_"))
    if len(sites) != 34:
        raise SystemExit(f"wrong number of genuine syscall sites: {elf}")
    for name in sites:
        site = table[name]
        ret = table["gfcntl_return_" + name.removeprefix("gfcntl_site_")]
        if elf_text[site - elf_vma:site - elf_vma + 2] != b"\x0f\x05" or ret != site + 2:
            raise SystemExit(f"not an actual SYSCALL/return pair: {elf} {name}")
    for name in ("gfcntl_user_ok", "gfcntl_user_bad"):
        offset = table[name] - elf_vma
        if elf_text[offset:offset + 2] != b"\x0f\x0b":
            raise SystemExit(f"missing real UD2 observer: {elf} {name}")
    return {"native_objects_bound": len(objects), "syscall_sites": len(sites),
            "user_code_bytes": table["gfcntl_user_end"] - table["gfcntl_user_start"],
            "user_ok_rip": 0x400000 + table["gfcntl_user_ok"] - table["gfcntl_user_start"],
            "user_bad_rip": 0x400000 + table["gfcntl_user_bad"] - table["gfcntl_user_start"]}


def main(compiler):
    compiler = str(Path(compiler).resolve())
    os.chdir(Path(__file__).resolve().parents[1])
    if sha(Path(compiler).read_bytes()) != LOCK:
        raise SystemExit("wrong pinned HIA compiler identity")
    Path("build").mkdir(exist_ok=True)
    run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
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
        control_source = Path("build", f"guest-fcntl-{case}.hepta")
        control_source.write_bytes(changed)
        obj, meta = compile_object(compiler, case, changed, "f0", name)
        meta["source"] = str(control_source)
        if meta["native_text_sha256"] == metadata[name]["native_text_sha256"]:
            raise SystemExit(f"control did not change machine code: {case}")
        variants[case] = (name, obj, meta)
    report = {"compiler_sha256": LOCK, "scope": "bounded HIA fcntl composed with non-HIA CPL3 bridge",
              "full_linux_acceptance": "HOLD", "cases": {}}
    for case in CASES:
        linked, records = dict(objects), dict(metadata)
        if case in variants:
            name, obj, meta = variants[case]
            linked[name], records[name] = obj, meta
        boot = Path("build", f"guest-fcntl-{case}-boot.o")
        elf = Path("build", f"guest-fcntl-{case}.elf")
        image = Path("build", f"guest-fcntl-{case}-multiboot.elf")
        flags = ["-DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1", "-DHEPTAKERNEL_TEST_SYSCALL_GUEST_FCNTL=1"]
        if case == "omit-r12-restore":
            flags.append("-DHEPTAKERNEL_TEST_GFCNTL_OMIT_R12=1")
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
              f"{bound['syscall_sites']} genuine SYSCALL sites; {sha(image.read_bytes())}")
    report["inputs"] = {str(p): sha(p.read_bytes()) for p in (
        Path("arch/x86_64/boot.S"), Path("arch/x86_64/vfs_guest_fcntl.inc.S"),
        Path("arch/x86_64/linker.ld"), Path(__file__), Path("tests/boot-cases.json"),
        Path("tests/test_guest_fcntl.py"),
    )}
    Path("build/guest-fcntl-build-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
