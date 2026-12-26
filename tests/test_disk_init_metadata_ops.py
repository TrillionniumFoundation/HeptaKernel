#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the third provider's exact ABI, linked instructions and full VFS regression."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import build_disk_init_metadata_ops as metadata
import disk_init_file_profile_regression as regression
import test_disk_init_file_ops_split as split
from build_disk_init_credential_queries import digest, require
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
import userviews_contract as contract

# Ordered signatures as parameter codes, result, effects and call sites.
DISPATCH = {"memfd_dispatch": ([7, 7, 1], 1, 14, 1)}
INNER = {
    "before_xattr": ([7, 7, 1], 1, 14, 1),
    "file_access": ([7, 1, 1], 1, 10, 1),
    "file_fd": ([7, 1], 1, 10, 1),
    "file_rename_ready": ([7], 5, 10, 1),
    "hardlink_lookup": ([7, 7, 1, 2], 1, 10, 1),
}


def source_checks():
    original, files = metadata.parent.compose()
    front, core, extra = metadata.compose()
    parent = split.definitions(files)
    kept, moved = split.definitions(core), split.definitions(extra)
    shared = kept.keys() & moved.keys()
    require(front == original and len(parent) == 121 and kept | moved == moved | kept == parent,
            "provider definition changed")
    require(shared == {b"dir_clear", b"uc_frame_read_frame", b"uc_frame_write_word", b"utimes_target"}
            and b"memfd_dispatch" not in kept, "unexpected shared definition")
    for bad in (files.replace(b"fn file_access(", b"fn missing("),
                files.replace(b"fn file_fd(c:mutbuf", b"fn file_fd(c:readbuf"),
                files.replace(b'{"function":"file_access"}', b'{"function":"unexpected"}'),
                files.replace(b"exports(memfd_dispatch,", b"exports(swapped,")):
        require(files != bad, "missing mutation anchor")
        try:
            metadata.partition(bad)
        except ValueError:
            continue
        raise ValueError("accepted changed metadata partition")
    return dict(definitions=len(parent), shared_helpers=len(shared), rejected=4)


def ordinary(raw, linked, exports, imports):
    """Rebuild the exact metadata bytes and resolve every external call in .text."""
    parsed = elf(raw)
    sections, records = parsed["sections"], parsed["records"]
    require(struct.unpack_from("<HHI", raw, 16) == (1, 62, 1)
            and set(sections) == {"", ".text", ".symtab", ".strtab", ".shstrtab",
                                 ".note.GNU-stack", ".rela.text", ".hia.abi"}, "ordinary ELF")
    code = bytearray(sections[".text"]["data"])
    specs = exports | imports
    require(not exports.keys() & imports.keys() and len(records) == len(specs) + 2,
            "ordinary symbol count")
    expected = bytearray(struct.pack("<8s3Q", b"HIALVW01", 1, len(specs), 320))
    bases = set()
    for i, (name, (params, result, effects, sites)) in enumerate(specs.items(), 2):
        exported = name in exports
        slots = params + [0] * (16 - len(params))
        require(sum(2 if x in (6, 7) else 1 for x in params) <= 6 and not effects & ~14,
                f"invalid ordinary ABI for {name}")
        expected.extend(struct.pack("<5Q16Q128s3Q", 2 if exported else 1, len(name), len(params),
                                    result, effects, *slots, name.encode("ascii"), i,
                                    0 if exported else sites, 1))
        sym = records[i]
        require((sym["name"], sym["info"], sym["other"]) == (name, 18, 0),
                f"ordinary symbol mismatch for {name}")
        final = linked["symbols"][name]
        require(final["section"] == linked["sections"][".text"]["index"] and
                final["info"] == 18, f"unresolved symbol {name}")
        if exported:
            require(sym["section"] == 1 and 0 <= sym["value"] < sym["value"] + sym["size"] <= len(code)
                    and sym["size"] == final["size"], f"export mismatch for {name}")
            bases.add(final["value"] - sym["value"])
        else:
            require(sym["section"] == sym["value"] == sym["size"] == 0, f"defined import {name}")
    section = sections[".hia.abi"]
    require((section["type"], section["flags"], section["alignment"]) == (1, 0, 8)
            and section["data"] == expected and
            linked["sections"][".hia.abi"]["data"].count(expected) == 1,
            "ordinary metadata mismatch")
    require(len(bases) == 1, "inconsistent linked base")
    base = bases.pop()
    rel = sections[".rela.text"]
    require((rel["type"], rel["stride"], rel["info"], rel["link"]) == (4, 24, 1, 2)
            and len(rel["data"]) == 24 * sum(v[3] for v in imports.values()), "relocation table")
    seen, counts = set(), Counter()
    for offset, info, addend in struct.iter_unpack("<QQq", rel["data"]):
        index, kind = info >> 32, info & 0xffffffff
        require(index < len(records) and kind == 4 and addend == -4 and offset not in seen
                and 1 <= offset <= len(code) - 4 and code[offset - 1:offset + 4] == b"\xe8" + bytes(4),
                "invalid ordinary relocation")
        seen.add(offset)
        target = records[index]["name"]
        require(target in imports, "unexpected relocation target")
        counts[target] += 1
        delta = linked["symbols"][target]["value"] - (base + offset + 4)
        require(-(1 << 31) <= delta < (1 << 31), "call outside rel32")
        struct.pack_into("<i", code, offset, delta)
    require(counts == {name: spec[3] for name, spec in imports.items()}, "ordinary calls differ")
    text = linked["sections"][".text"]
    start = base - text["address"]
    require(start >= 0 and text["data"][start:start + len(code)] == code, "linked routine changed")
    return dict(base=base, bytes=len(code), linked_text_sha256=digest(code),
                object_sha256=digest(raw), relocations=len(seen), exports=len(exports))


def negative_checks(raw, linked, exports, imports):
    sections = elf(raw)["sections"]
    mutations = ((".hia.abi", 32 + 32), (".hia.abi", 32 + 40), (".hia.abi", 32 + 312),
                 (".symtab", 2 * 24 + 4), (".rela.text", 8), (".rela.text", 16),
                 (".text", 0))
    for name, at in mutations:
        other = bytearray(raw)
        other[sections[name]["offset"] + at] ^= 1
        try:
            ordinary(bytes(other), linked, exports, imports)
        except ValueError:
            continue
        raise ValueError(f"accepted modified {name} at {at}")
    return len(mutations)


def abi_checks(output, directory=None, metadata_object=None, *, inner=INNER, route=False,
               seal_guard=False):
    require(inner.keys() == INNER.keys() and
            all(inner[name][:3] == spec[:3] and inner[name][3] > 0 for name, spec in INNER.items()),
            "metadata signatures changed")
    directory = directory or output / "native-objects"
    core = directory / "102-file-ops.o"
    extra = metadata_object or directory / "103-metadata-ops.o"
    front = (directory / "075-usercopy-frame.o").read_bytes()
    executable = output / "guest.elf"
    linked = elf(executable.read_bytes())
    dispatch = DISPATCH | ({"metadata_route": ([1, 1], 5, 0, 1)} if route else {})
    if seal_guard:
        require(route, "seal guard requires metadata route")
        dispatch["seal_guard"] = ([7, 7, 7], 1, 10, 1)
    specs = dict(imports=split.IMPORTS | dispatch, exports=split.EXPORTS)
    frame = contract.inspect_object(front, **specs)
    binding = contract.linked_binding(front, executable, **specs)
    reports = {}
    for key, path, exports, imports in (("files", core, split.BOUNDARY | INNER, split.OPEN),
                                       ("metadata", extra, dispatch, inner)):
        raw = path.read_bytes()
        reports[key] = ordinary(raw, linked, exports, imports)
        reports[key]["rejected"] = negative_checks(raw, linked, exports, imports)
    direct = split.BOUNDARY.keys() | dispatch.keys()
    caller = {"records": [r for r in frame["records"] if r["name"] in direct]}
    files, moved = abi_records(core), abi_records(extra)
    users = contract.bind_ordinary_providers(caller, files + moved)
    imports = contract.bind_ordinary_providers({"records": moved}, files)
    require({x["name"] for x in users} == direct and {x["name"] for x in imports} == INNER.keys(),
            "incomplete metadata binding")
    return dict(linked=binding, bindings=len(users), metadata_bindings=len(imports),
                relocations=len(frame["relocations"]), **reports)


def guests(output, wrapper, profile="xattrat"):
    wrapper = wrapper.resolve(strict=True)
    fixtures = regression.workloads(profile)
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
    result = metadata.build(compiler, disjoint, output)
    result["source"] = source_checks()
    result["abi"] = abi_checks(output)
    library = output / "providers.so"
    result["host"] = regression.host_checks(library, "xattrat")
    comparisons = {}
    for name, count in (("memfd", 339), ("utimes", 512), ("xattr", 1134), ("xattrat", 1053)):
        script = ROOT / "tests" / f"test_disk_init_{name}.py"
        actual = subprocess.check_output([sys.executable, "-I", "-S", "-B", script,
                                          "--linux-child", library], timeout=150)
        comparisons[name] = json.loads(actual)
        require(comparisons[name] == count, f"{name} Linux coverage")
    result["linux"] = comparisons
    if wrapper:
        result["guests"] = guests(output, wrapper)
    (output / "metadata-report.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    parser.add_argument("--disjoint", type=Path, required=True)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(campaign(args.compiler, args.disjoint, args.output, args.qemu), sort_keys=True))
