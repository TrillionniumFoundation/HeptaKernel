#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify the shared metadata selector and its exact linked ABI."""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import build_disk_init_metadata_route as route
import disk_init_file_profile_regression as regression
import test_disk_init_metadata_ops as metadata
from build_disk_init_credential_queries import require

PROFILE = "metadata_route"
FCNTL = {*range(3, 12), 15, 16, 17, 36, 37, 38, 1027, 1028, 1033, 1034, 1035, 1036}
DIRECT = {74, 75, 86, 132, 187, *range(188, 200), 221, 235, 261, 265, 277, 280, 306, 319,
          *range(463, 467)}


def source_checks():
    original, files, attrs = route.parent.compose()
    frame, stable, moved = route.compose()
    require(stable == files and len(frame) < len(original), "metadata split changed file unit")
    require(all(b"fn " + name + b"(" not in frame and route.definition(original, name)
                == route.definition(moved, name) for name in route.HELPERS),
            "metadata helper mismatch")
    cases = (
        (original.replace(b"bool.or(prior_claim,ram_claim)", b"bool.and(prior_claim,ram_claim)"),
         files, attrs),
        (original, files.replace(b"fn utimes_route(", b"fn other_route("), attrs),
        (original, files, attrs.replace(b"fn owner_command(", b"fn owner_changed(")),
        (original, files, attrs + route.definition(attrs, b"status_request")),
    )
    for bad in cases:
        require(bad != (original, files, attrs), "missing drift control")
        try:
            route.augment(*bad)
        except ValueError:
            continue
        raise ValueError("accepted changed input")
    return dict(front_bytes_saved=len(original) - len(frame), helpers=len(route.HELPERS),
                rejected=len(cases))


def abi_checks(output, directory=None, metadata_object=None):
    inner = dict(metadata.INNER, file_fd=([7, 1], 1, 10, 2))
    return metadata.abi_checks(output, directory, metadata_object, inner=inner, route=True)


def selector_checks(library, *, extra=(), prctl=()):
    selector = C.CDLL(str(library)).metadata_route
    selector.argtypes = [C.c_uint64, C.c_uint64]
    selector.restype = C.c_uint8
    total = claimed = 0
    commands = (*range(1040), 21531, 21536, 21537, 21538, 21584, 21585, 0xffffffff)
    for nr in (*range(512), 0xffffffff):
        for cmd in commands:
            expected = (nr in DIRECT or nr in extra or (nr == 72 and cmd in FCNTL)
                        or (nr == 16 and cmd == 21537) or (nr == 157 and cmd in prctl))
            got = selector(nr, cmd)
            require(got == int(expected), f"route {nr} {cmd} gave {got}")
            total += 1
            claimed += got
    return dict(cases=total, claimed=claimed)


def campaign(compiler, disjoint, output, wrapper=None):
    output = output.resolve()
    result = route.build(compiler, disjoint, output)
    result["source"] = source_checks()
    result["abi"] = abi_checks(output)
    library = output / "providers.so"
    result["selector"] = selector_checks(library)
    result["host"] = regression.host_checks(library, PROFILE)
    comparisons = {}
    for name, count in (("tmpfile", 888), ("utimes", 512), ("xattr", 1134),
                        ("fd_queries", 1782), ("ram_advice", 3228)):
        script = ROOT / "tests" / f"test_disk_init_{name}.py"
        option = "--linux-child-linkat" if name == "tmpfile" else "--linux-child"
        actual = subprocess.check_output([sys.executable, "-I", "-S", "-B", script,
                                          option, library], timeout=150)
        comparisons[name] = json.loads(actual)
        require(comparisons[name] == count, f"{name} Linux coverage")
    result["linux"] = comparisons
    if wrapper:
        result["guests"] = metadata.guests(output, wrapper, PROFILE)
    (output / "metadata-route-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.disjoint, args.output, args.qemu), sort_keys=True))
