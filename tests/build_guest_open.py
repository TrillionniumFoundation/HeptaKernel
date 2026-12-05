#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind original native HIA bytes to real CPL3 open-existing inode/OFD I/O images."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_pwrite import LOCK, OBJECTS, run
from guest_open_scenario import SCENARIO, expected_state
from test_guest_open_native import Model

SUBJECTS = (
    ("src/vfs_open_existing_path.hepta", "f0", "gopen_path_f0"),
    ("src/vfs_open_owner.hepta", "f0", "gopen_owner_f0"),
    ("src/vfs_fd_lifecycle.hepta", "f0", "gopen_install_f0"),
    ("src/vfs_fd_duplicate_lowest.hepta", "f0", "gopen_dup_f0"),
    ("src/vfs_fd_final_close.hepta", "f0", "gopen_close_f0"),
    ("src/vfs_fd_flags_sidecar.hepta", "f0", "gopen_flags_f0"),
    ("src/vfs_fd_route.hepta", "f0", "gopen_route_f0"),
    ("src/vfs_ram_file.hepta", "f0", "gopen_ram_f0"),
    ("src/vfs_ram_file_truncate.hepta", "f0", "gopen_trunc_f0"),
    ("src/x86_guest_io_admit.hepta", "guest_io_admit", "gopen_admit_f0"),
    ("src/x86_guest_io_copy.hepta", "f0", "gopen_copy_f0"),
)
CONTROLS = {
    "omit-read-copy": ("gopen_owner_f0", b"  _ = buffer.store(user_byte_u,user_byte_index,user_byte_value)\n", b""),
    "omit-inode-copy": ("gopen_owner_f0", b"  _ = buffer.store(inode_byte_s,inode_byte_index,inode_byte_value)\n", b""),
    "ignore-append": ("gopen_owner_f0", b"start_unbounded_position:u64 = select(start_appending,start_size,start_cursor)", b"start_unbounded_position:u64 = select(start_appending,start_cursor,start_cursor)"),
    "reset-dup-cursor": ("gopen_owner_f0", b"select(fields_zero_cursor,fields_zero,fields_cursor)", b"select(fields_zero_cursor,fields_zero,fields_zero)"),
    "ignore-name-byte": ("gopen_path_f0", b"compare.eq(compare_byte_qb,compare_byte_db)", b"compare.eq(compare_byte_qb,compare_byte_qb)"),
    "ignore-cloexec": ("gopen_path_f0", b"select(known_flags_isclo,known_flags_one,known_flags_zero)", b"select(known_flags_isclo,known_flags_zero,known_flags_zero)"),
    "range-shortcut": ("gopen_admit_f0", b"compare.le(rn,room)", b"compare.eq(rn,rn)"),
}
BRIDGE_CONTROLS = {
    "metadata-tail": "HEPTAKERNEL_TEST_GOPEN_BAD_META_TAIL",
    "metadata-reply": "HEPTAKERNEL_TEST_GOPEN_BAD_META_REPLY",
    "io-tail": "HEPTAKERNEL_TEST_GOPEN_BAD_IO_TAIL",
    "io-payload": "HEPTAKERNEL_TEST_GOPEN_BAD_IO_PAYLOAD",
    "inode-epoch": "HEPTAKERNEL_TEST_GOPEN_BAD_INODE_EPOCH",
    "corrupt-r10": "HEPTAKERNEL_TEST_GOPEN_CORRUPT_R10",
}
CASES = ("ok", *CONTROLS, *BRIDGE_CONTROLS)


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


def compile_object(compiler, name, source, original, alias, prefix="guest-open"):
    raw = Path("build", f"{prefix}-{name}-raw.o")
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
        output = Path("build", f"{prefix}-{name}.o")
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


def verify_linked(elf, image, objects, scenario=SCENARIO):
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
    sites = sorted(name for name in table if name.startswith("gopen_site_"))
    if len(sites) != len(scenario):
        raise SystemExit(f"wrong number of genuine syscall sites: {elf}")
    for name in sites:
        site = table[name]
        ret = table["gopen_return_" + name.removeprefix("gopen_site_")]
        if elf_text[site - elf_vma:site - elf_vma + 2] != b"\x0f\x05" or ret != site + 2:
            raise SystemExit(f"not an actual SYSCALL/return pair: {elf} {name}")
    for name in ("gopen_user_ok", "gopen_user_bad"):
        offset = table[name] - elf_vma
        if elf_text[offset:offset + 2] != b"\x0f\x0b":
            raise SystemExit(f"missing real UD2 observer: {elf} {name}")
    return {"native_objects_bound": len(objects), "syscall_sites": len(sites),
            "user_code_bytes": table["gopen_user_end"] - table["gopen_user_start"],
            "user_ok_rip": 0x400000 + table["gopen_user_ok"] - table["gopen_user_start"],
            "user_bad_rip": 0x400000 + table["gopen_user_bad"] - table["gopen_user_start"]}


def main(compiler, *, native_entry_compiler_dir=None, native_return_compiler_dir=None):
    compiler = str(Path(compiler).resolve())
    os.chdir(Path(__file__).resolve().parents[1])
    if sha(Path(compiler).read_bytes()) != LOCK:
        raise SystemExit("wrong pinned HIA compiler identity")
    Path("build").mkdir(exist_ok=True)
    run(sys.executable, "tools/pack_boot_cases.py", "tests/boot-cases.json", "build/boot-cases.bin")
    Path("build/guest-open-initial-state.bin").write_bytes(Model().encode())
    Path("build/guest-open-expected-state.bin").write_bytes(expected_state())
    objects, sources, metadata, entries = {}, {}, {}, {}
    for src, original, alias in (*OBJECTS[:-2], *SUBJECTS):
        name = alias or Path(src).stem
        source = Path(src).read_bytes()
        obj, meta = compile_object(compiler, name, source, original, alias)
        meta["source"] = src
        objects[name], sources[name], metadata[name], entries[name] = obj, source, meta, original
    native_entry = None
    if native_entry_compiler_dir is not None:
        from native_guest_entry import prepare
        added, records, native_entry = prepare(native_entry_compiler_dir, compile_object, "guest-open")
        objects.update(added); metadata.update(records)
    native_return = None
    if native_return_compiler_dir is not None:
        assert native_entry_compiler_dir is not None, 'native return requires native initial entry'
        from native_guest_return import prepare as prepare_return
        added, records, native_return = prepare_return(compiler, native_entry_compiler_dir,
            native_return_compiler_dir, compile_object, "guest-open")
        objects.update(added); metadata.update(records)
    variants = {}
    for case, (name, old, new) in CONTROLS.items():
        source = sources[name]
        if source.count(old) != 1:
            raise SystemExit(f"lost unique mutation anchor: {case}")
        changed = source.replace(old, new)
        control_source = Path("build", f"guest-open-{case}.hepta")
        control_source.write_bytes(changed)
        obj, meta = compile_object(compiler, case, changed, entries[name], name)
        meta["source"] = str(control_source)
        if meta["native_text_sha256"] == metadata[name]["native_text_sha256"]:
            raise SystemExit(f"control did not change machine code: {case}")
        variants[case] = name, obj, meta
    report = {"compiler_sha256": LOCK,
              "scope": "native namespace and shared inode/dynamic OFD publication through actual CPL3",
              "full_linux_acceptance": "HOLD", "cases": {}}
    if native_entry is not None:
        report["native_entry"] = native_entry
    if native_return is not None: report["native_return"] = native_return
    for case in CASES:
        linked, records = dict(objects), dict(metadata)
        if case in variants:
            name, obj, meta = variants[case]
            linked[name], records[name] = obj, meta
        boot = Path("build", f"guest-open-{case}-boot.o")
        elf = Path("build", f"guest-open-{case}.elf")
        image = Path("build", f"guest-open-{case}-multiboot.elf")
        flags = ["-DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1", "-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN=1"]
        if native_entry is not None:
            flags.extend("-D" + flag + "=1" for flag in native_entry["flags"])
        if native_return is not None: flags.extend("-D" + flag + "=1" for flag in native_return["flags"])
        if case in BRIDGE_CONTROLS:
            flags.append("-D" + BRIDGE_CONTROLS[case] + "=1")
        run("cc", *flags, "-c", "-m64", "-nostdlib", "-fno-pie", "-o", boot, "arch/x86_64/boot.S")
        if native_return is not None:
            from native_guest_return import check_boot
            check_boot(boot)
        elif native_entry is not None:
            from native_guest_entry import check_boot
            check_boot(boot)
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
    root = Path(__file__).resolve().parents[1]
    observer_paths = (
        "arch/x86_64/boot.S", "arch/x86_64/vfs_guest_open.inc.S", "arch/x86_64/vfs_guest_open_user.inc.S",
        "arch/x86_64/linker.ld", "tests/build_guest_open.py", "tests/test_guest_open.py",
        "tests/guest_open_scenario.py", "tests/test_guest_open_native.py", "tests/test_guest_pio_native.py",
        "tests/test_guest_io_native.py", "tests/build_guest_pwrite.py", "tests/test_guest_fcntl.py",
        "tests/build_guest_fcntl.py", "tests/boot-cases.json", "tools/pack_boot_cases.py",
        "tests/native_guest_entry.py", "tools/bootstrap_hia_kernel.py",
        "compatibility/hia-kernel-toolchain-lock.json",
    )
    observer_paths += ("arch/x86_64/vfs_guest_open_otrunc.inc.S",)
    if native_return is not None:
        from native_guest_return import INPUTS as RETURN_INPUTS
        observer_paths += RETURN_INPUTS
    report["inputs"] = {name: sha((root / name).read_bytes()) for name in observer_paths}
    report["fixture_state"] = {name: sha(Path("build", name).read_bytes()) for name in (
        "guest-open-initial-state.bin", "guest-open-expected-state.bin")}
    Path("build/guest-open-build-report.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("compiler")
    parser.add_argument("--native-entry-compiler-dir", type=Path)
    parser.add_argument("--native-return-compiler-dir", type=Path)
    args = parser.parse_args()
    main(args.compiler, native_entry_compiler_dir=args.native_entry_compiler_dir,
         native_return_compiler_dir=args.native_return_compiler_dir)
