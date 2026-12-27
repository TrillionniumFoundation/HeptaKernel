#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Rebuild a disk-init kernel from actual ET_REL files and compare its loaded image."""
import argparse
import ctypes as C
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_kernel_link as kernel
from disk_init_boot_observe import require


def providers(folder):
    # Older system-link builds lack a link-order receipt. Recover the order
    # from the fault proof and bind each provider to the compatibility digest.
    pins = json.loads((folder.parent / "compat.json").read_bytes())["providers"]
    inventory = {sha256(p.read_bytes()).hexdigest(): p for p in folder.rglob("*.o")}
    index = {}
    for pin in pins.values():
        path = inventory[pin]
        for name, sym in kernel.parse(path.read_bytes())["symbols"].items():
            if sym["section"] and sym["info"] == 18:
                require(name not in index, "duplicate provider export")
                index[name] = path
    proof = json.loads((folder / "fault.json").read_bytes())["complete_native_text_binding"]
    paths = [index[next(iter(row["exports"]))] for row in proof]
    require(len(set(paths)) == len(paths) == len(pins) and
            all(all(index[name] == p for name in row["exports"]) for row, p in zip(proof, paths)),
            "provider order or exports changed")
    return [folder / name for name in ("start32.o", "runtime.o", "trapbank.o")] + paths


def flip(data, index, bit=1):
    return data[:index] + bytes([data[index] ^ bit]) + data[index+1:]


def exercise(writer, folder):
    paths = providers(folder)
    objects = [p.read_bytes() for p in paths]
    stream = kernel.archive(objects)
    product = kernel.emit(writer, stream, 0x25)
    require(product == kernel.emit(writer, stream, 0x68), "kernel output differs on repetition")
    values = kernel.layout.inputs(folder)
    result = kernel.verify_pair(objects, product, values)
    reference = (folder / "guest.elf").read_bytes()
    prior, after = (kernel.parse(raw) for raw in (reference, product))
    stop = after["sections"][".symtab"]["offset"]
    require(prior["symbols"] == after["symbols"] and prior["sections"].keys() == after["sections"].keys()
            and product[:40] == reference[:40] and product[48:stop] == reference[48:stop],
            "loaded bytes, metadata, symbols or entry differ")
    for key, row in prior["sections"].items():
        if key not in (".symtab", ".strtab", ".shstrtab", ".bss"):
            require(row == after["sections"][key], "section differs: " + key)
    if (folder / kernel.BLANK).exists():
        require(product == reference, "kernel-link build failed exact reproduction")

    # The linker may fill scratch and image data on failure. Neither region
    # may spill past the caller's declared bound.
    checks = 0
    guard = b"\x7a" * 64
    work = C.create_string_buffer(kernel.WORK + len(guard))
    out = C.create_string_buffer(kernel.LIMIT + len(guard))
    work[kernel.WORK:] = out[kernel.LIMIT:] = guard

    def refuse(data, arena=kernel.WORK, bound=kernel.LIMIT):
        nonlocal checks
        size = writer(data, len(data), work, arena, out, bound)
        require(size == -22 and work[kernel.WORK:] == out[kernel.LIMIT:] == guard,
                "malformed objects accepted or guard changed at test " + str(checks))
        checks += 1

    for step in (-1, 1):
        refuse(stream, arena=kernel.WORK+step)
        refuse(stream, bound=kernel.LIMIT+step)
    for data in (stream[:64], stream[:-1], stream+b"\x00", flip(stream, 1), flip(stream, 4)):
        refuse(data)
    origin = 8
    for number, obj in enumerate(objects):
        if number in (0, 1, 2, 3, len(objects)-1):
            table, = unpack_from("<Q", obj, 40)
            for i in (*range(0, 60, 4), 60, 62):
                refuse(flip(stream, origin+i))
            if number == 1:
                refuse(flip(stream, origin+152840))
            else:
                for i in (68, 72, 88, 92, 100, 112):
                    refuse(flip(stream, origin+table+i))
                rows = kernel.parse(obj)["sections"]
                names = rows[".shstrtab"]
                if any(key.startswith(".hia.") for key in rows):
                    refuse(flip(stream, origin+table+7*64+3, 128))
                    refuse(flip(stream, origin+names["offset"]+names["data"].index(b".hia.")))
                for row in rows.values():
                    if row["type"] == 4 and row["size"]:
                        rel = row["offset"]
                        offset, _, symbol = unpack_from("<QII", obj, rel)
                        for i in (4, 8, 15, 16, 20):
                            refuse(flip(stream, origin+rel+i))
                        refuse(flip(stream, origin+64+offset))
                        refuse(flip(stream, origin+rows[".symtab"]["offset"]+24*symbol+3, 128))
        origin += len(obj)+4
    first = kernel.parse(objects[0])["sections"][".rela.text.boot"]
    offset, = unpack_from("<Q", first["data"])
    for i in (*range(0, 176, 4), 4096, 4112, 4112+offset, stop-1,
              *(row["offset"] for key, row in after["sections"].items() if key.startswith(".hia."))):
        try:
            kernel.verify_pair(objects, flip(product, i), values)
        except ValueError:
            checks += 1
        else:
            raise AssertionError("modified output accepted at " + str(i))
    return dict(status="PASS", rejections=checks, objects=len(paths), reference_sha256=sha256(reference).hexdigest(),
                exact=product == reference, **result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disjoint-compiler", type=Path, required=True)
    parser.add_argument("--image", type=Path, action="append", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        writer = kernel.compile_writer(Path(tmp), args.disjoint_compiler)
        for folder in args.image:
            print(json.dumps(exercise(writer, folder), sort_keys=True), flush=True)
