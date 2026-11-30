#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile bounded ioctl encoding/decoding assertions against pinned UAPI blobs."""
import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile


# The size field width, direction values, and effective max are independent
# expectations, not values parsed back from the subject headers.
# (reported size bits, dir bits, NONE, READ, WRITE, largest payload)
GENERIC = (14, 2, 0, 2, 1, 16383)
LEGACY = (13, 3, 1, 2, 4, 8191)
PROFILES = {
    "alpha": LEGACY,
    "asm-generic": GENERIC,
    "mips": LEGACY,
    "parisc": (14, 2, 0, 1, 2, 16383),
    "powerpc": LEGACY,
    "sparc": (13, 3, 1, 2, 4, 16383),
}
ARCH_HEADER = re.compile(rb"arch/([^/]+)/include/uapi/asm/ioctl\.h")
GENERIC_HEADER = b"include/uapi/asm-generic/ioctl.h"
INVENTORY = runpy.run_path(str(Path(__file__).with_name("linux_inventory.py")))


def pinned_headers(repo, commit):
    listing = INVENTORY["git"](repo, "ls-tree", "-r", "--full-tree", "-z",
                               commit, "--", "arch", GENERIC_HEADER.decode())
    headers = {}
    for row in INVENTORY["tree_listing_rows"](listing):
        metadata, _, path = row.partition(b"\t")
        match = ARCH_HEADER.fullmatch(path)
        if not match and path != GENERIC_HEADER:
            continue
        profile = match[1].decode("ascii") if match else "asm-generic"
        mode, kind, oid = metadata.decode("ascii").split()
        if profile in headers or (mode, kind) != ("100644", "blob"):
            raise ValueError(f"duplicate or nonregular override: {path!r}")
        raw = INVENTORY["git"](repo, "cat-file", "blob", oid)
        if INVENTORY["git_object_oid"](b"blob", raw) != oid:
            raise ValueError(f"source ioctl header does not hash to its pinned OID: {path!r}")
        headers[profile] = (path.decode(), oid, raw)
    if set(headers) != set(PROFILES):
        raise ValueError(f"tracked ioctl headers differ from the explicit profile set: "
                         f"{sorted(headers)!r}")
    return headers


def assertions(profile, include):
    sizebits, dirbits, none, read, write, largest = PROFILES[profile]
    shift = 16 + sizebits
    low = 0xA55A

    def encoded(direction, size):
        return direction << shift | size << 16 | low

    tests = [
        ("_IOC_NRBITS", 8), ("_IOC_TYPEBITS", 8),
        ("_IOC_SIZEBITS", sizebits), ("_IOC_DIRBITS", dirbits),
        ("_IOC_NRSHIFT", 0), ("_IOC_TYPESHIFT", 8),
        ("_IOC_SIZESHIFT", 16), ("_IOC_DIRSHIFT", shift),
        ("_IOC_NONE", none), ("_IOC_READ", read), ("_IOC_WRITE", write),
    ]
    for call, direction, count in (
        ("_IO(0xa5u, 0x5au)", none, 0),
        ("_IOR(0xa5u, 0x5au, payload3)", read, 3),
        ("_IOW(0xa5u, 0x5au, payload3)", write, 3),
        ("_IOWR(0xa5u, 0x5au, payload3)", read | write, 3),
        ("_IOR(0xa5u, 0x5au, payload_max)", read, largest),
    ):
        tests.extend([(call, encoded(direction, count)),
                      (f"_IOC_DIR({call})", direction),
                      (f"_IOC_SIZE({call})", count),
                      (f"_IOC_TYPE({call})", 0xA5),
                      (f"_IOC_NR({call})", 0x5A)])
    if profile == "sparc":
        # The upper size bit is also the low raw direction bit. Decoding
        # must not mistake that bit for NONE in a READ request.
        call = "_IOR(0xa5u, 0x5au, payload_overlap)"
        tests.extend([(call, 0x6000A55A), (f"_IOC_DIR({call})", 2),
                      (f"_IOC_SIZE({call})", 8192)])
    prelude = (f"#include <{include}>\n"
               "typedef unsigned char payload3[3];\n"
               f"typedef unsigned char payload_max[{largest}];\n"
               "typedef unsigned char payload_overlap[8192];\n")
    source = prelude + "".join(f'_Static_assert(({expr}) == {expected}u, "probe_{i}");\n'
                               for i, (expr, expected) in enumerate(tests))
    return source.encode("ascii"), len(tests)


def check(repo, lock, cc):
    commit, root = INVENTORY["pinned_root"](repo, lock)
    headers = pinned_headers(repo, commit)
    results = []
    with tempfile.TemporaryDirectory(prefix="heptakernel-ioctl-headers-") as tmp:
        directory = Path(tmp)
        generic = directory / "asm-generic" / "ioctl.h"
        generic.parent.mkdir()
        generic.write_bytes(headers["asm-generic"][2])
        isolated = directory / "arch" / "ioctl.h"
        isolated.parent.mkdir()
        for profile in sorted(headers):
            path, oid, blob = headers[profile]
            include = "asm-generic/ioctl.h" if profile == "asm-generic" else "arch/ioctl.h"
            isolated.write_bytes(blob)
            source, count = assertions(profile, include)
            run = subprocess.run([cc, "-std=c11", "-pedantic-errors", "-Werror",
                                  "-nostdinc", "-I", str(directory), "-fsyntax-only",
                                  "-x", "c", "-"], input=source, capture_output=True, timeout=10)
            if run.returncode:
                raise ValueError(f"{profile} ioctl assertions failed:\n"
                                 f"{run.stderr.decode('utf-8', 'replace')}")
            results.append({"profile": profile, "path": path, "blob_oid": oid,
                            "static_assertions": count})
    return {"schema": "heptakernel.pinned-ioctl-header-profiles.v1",
            "status": "BOUNDED_HEADER_MACRO_ASSERTIONS_PASSED",
            "linux_commit": commit, "linux_root_tree": root, "profiles": results,
            "assertions": sum(profile["static_assertions"] for profile in results),
            "architecture_abi_complete": False, "typed_argument_layouts_checked": False,
            "target_binaries_run": False, "full_rewrite_complete": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--lock", type=Path,
                        default=Path("compatibility/linux-source-lock.json"))
    parser.add_argument("--cc", default="cc")
    args = parser.parse_args()
    print(json.dumps(check(args.repo, args.lock, args.cc), sort_keys=True))


if __name__ == "__main__":
    main()
