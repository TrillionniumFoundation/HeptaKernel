#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the split file ABI, unchanged HIA definitions and cumulative workloads."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import build_disk_init_file_ops_split as split
import disk_init_file_profile_regression as regression
from build_disk_init_credential_queries import require
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
import userviews_contract as contract

# Parameter types, result, effects and number of caller relocations.
BOUNDARY = {
    "dir_rename": ([7, 7, 1], 1, 14, 1),
    "dir_statx": ([7, 7, 1], 1, 14, 1),
    "vfs_fallocate": ([6, 7], 1, 14, 1),
    "path_truncate": ([7, 7], 1, 14, 1),
    "dir_chmod": ([7, 7, 1], 1, 14, 1),
    "path_access": ([7, 7, 1], 1, 10, 1),
    "file_staged_open": ([7, 1, 5], 1, 10, 1),
    "file_chmod_fd": ([7, 1, 1], 1, 14, 1),
    "file_sync_stage": ([7, 1], 1, 14, 2),
    "how_open": ([7, 7], 1, 14, 1),
    "file_unlink": ([7, 7, 1], 1, 14, 1),
    "fs_stat": ([7, 7, 1], 1, 14, 1),
    "lock_request": ([7], 1, 14, 1),
    "lock_retire": ([7, 7, 1, 3], 3, 14, 1),
}
OPEN = {
    "native_vfs_open_packet": ([6, 6, 7], 3, 14, 1),
    "vfs_open_syscalls": ([6, 7, 7], 3, 14, 1),
}
IMPORTS = {
    **BOUNDARY, **OPEN,
    "native_disk_init_vm_frame": ([7, 7, 7], 3, 30, 1),
    "native_disk_init_usercopy_plan": ([6, 6, 7], 1, 14, 5),
    "vfs_write_preflight": ([6, 7], 1, 10, 2),
    "vfs_read_stage": ([6, 7, 7], 1, 14, 2),
    "native_vfs_write_commit": ([7, 7, 7], 1, 14, 2),
    "vfs_read_commit": ([7, 7, 7], 1, 14, 2),
    "native_vfs_fstat": ([6, 7, 6], 1, 14, 1),
    "native_vfs_newfstatat": ([6, 7, 6], 1, 14, 1),
    "native_vfs_legacy_open": ([7, 7, 7], 3, 14, 1),
    "vfs_fionread_syscalls": ([6, 7, 7], 3, 14, 1),
    "vfs_dupfd_syscalls": ([6, 7, 7], 3, 14, 1),
    "vfs_pio_preflight": ([6, 7], 1, 10, 2),
    "vfs_pread_stage": ([6, 7, 7], 1, 14, 2),
    "vfs_pio_commit": ([7, 7, 7], 1, 14, 2),
    "open_owner_rwf": ([6, 7, 7], 3, 14, 2),
    "ram_file_positional": ([6, 7, 7], 3, 14, 1),
    "native_disk_init_usercopy": ([6, 6, 7], 1, 30, 5),
}
EXPORTS = {split.ENTRY: ([7, 7, 7], 3, 30, 0)}


def definitions(source):
    return {body.split(b"(", 1)[0]: body for body in source.split(b"fn ")[1:]}


def source_checks():
    parent = split.PROFILES["flock"].compose()
    frame, files = split.compose()
    before = definitions(parent)
    retained, moved = definitions(frame), definitions(files)
    shared = retained.keys() & moved.keys()
    require(len(before) == 115 and len(shared) == 17 and
            retained | moved == moved | retained == before, "HIA definition changed")
    require(set(k.decode() for k in moved.keys() - retained.keys()) >= BOUNDARY.keys(),
            "private fallback at file ABI")
    for invalid in (parent.replace(b"fn fs_stat(", b"fn missing("),
                    parent.replace(b"fn lock_request(c:mutbuf)", b"fn lock_request(c:readbuf)"),
                    parent.replace(b'{"function":"file_unlink"}', b'{"function":"missing"}')):
        require(invalid != parent, "missing mutation anchor")
        try:
            split.partition(invalid)
        except ValueError:
            continue
        raise ValueError("accepted invalid partition")
    return dict(definitions=len(before), shared_helpers=len(shared), rejected=3)


def abi_checks(output, directory=None):
    if directory is None:
        directory = output / "native-objects"
    data = (directory / "075-usercopy-frame.o").read_bytes()
    specs = dict(imports=IMPORTS, exports=EXPORTS)
    user = contract.inspect_object(data, **specs)
    linked = contract.linked_binding(data, output / "guest.elf", **specs)
    records = []
    for path in sorted(directory.glob("*.o")):
        section = elf(path.read_bytes())["sections"].get(".hia.abi")
        if section and section["data"].startswith(b"HIALVW01"):
            records.extend(abi_records(path))
    bindings = contract.bind_ordinary_providers(user, records)
    require({row["name"] for row in bindings} == IMPORTS.keys() - contract.TERMINALS.keys(),
            "usercopy provider mismatch")
    ordinary = abi_records(directory / "102-file-ops.o")
    require(len(ordinary) == len(BOUNDARY) + len(OPEN), "file ABI record count")
    for row in ordinary:
        name = row["name"]
        expected = BOUNDARY[name][:3] + (0,) if name in BOUNDARY else OPEN[name]
        require(row["contract"] == 1 and row["kind"] == (2 if name in BOUNDARY else 1)
                and (row["parameters"], row["result"], row["effects"], row["calls"]) == expected,
                f"file ABI mismatch for {name}")
    inner = contract.bind_ordinary_providers({"records": ordinary}, records)
    require({row["name"] for row in inner} == OPEN.keys(), "ordinary imports")
    return dict(ordinary_bindings=len(bindings), file_bindings=len(inner),
                new_exports=len(BOUNDARY), relocations=len(user["relocations"]), linked=linked)


def guests(output, wrapper):
    wrapper = wrapper.resolve(strict=True)
    fixtures = regression.workloads("flock")
    module = regression.create

    def run(item):
        name, workload = item
        root = output / name
        root.mkdir()
        for image in ("guest.elf", "guest32.elf"):
            os.link(output / image, root / image)
        code, expected, count = workload()
        results = {}
        for board in ("pc", "q35"):
            observed = module.guest.boot(root, board, wrapper, code)
            results[board] = module.check(observed, expected, count)
            require(observed == module.guest.observe(root, board, wrapper) and
                    (code, expected, count) == workload(), f"{board} replay differs for {name}")
        return name, results

    with ThreadPoolExecutor(max_workers=2) as pool:
        return dict(pool.map(run, fixtures.items()))


def campaign(compiler, disjoint, output, wrapper=None):
    output = output.resolve()
    result = split.build(compiler, disjoint, output)
    result["source"] = source_checks()
    result["abi"] = abi_checks(output)
    library = output / "providers.so"
    result["host"] = regression.host_checks(library, "flock")
    result["access"] = regression.access.host_checks(library, file_modes=True, files=True)
    command = [sys.executable, "-I", "-S", "-B", ROOT / "tests/test_disk_init_flock.py",
               "--linux-child", library]
    result["linux"] = json.loads(subprocess.check_output(command, timeout=90))
    if wrapper:
        result["guests"] = guests(output, wrapper)
    (output / "split-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.disjoint, args.output, args.qemu), sort_keys=True))
