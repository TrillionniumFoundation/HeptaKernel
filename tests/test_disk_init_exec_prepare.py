#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the actual native ELF coordinator and both original providers.

Separate controlled-provider calls check ordering and full-width diagnostics.
Those calls supply no ELF-provider or guest execution credit.
"""
from __future__ import annotations

import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("ELF preparation tests require assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_exec_prepare_build_support as native
import test_elf64_load_segments as admission
import test_disk_init_elf_layout as images

MASK = (1 << 64) - 1
sha, identity = native.sha, native.identity


class Root:
    def __init__(self, raw):
        self.raw = bytes(raw)
        self.owner = C.create_string_buffer(b"\x69" * 32 + self.raw + b"\xb7" * 32, len(self.raw) + 64)
        self.pointer = C.addressof(self.owner) + 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == b"\x69" * 32 and raw[-32:] == b"\xb7" * 32
        return raw[32:-32]


def put(raw, offset, value):
    struct.pack_into("<Q", raw, offset, value & MASK)


def fixed_layout(image):
    """Decode the fixed two-segment policy with independent struct records."""
    if not 176 <= len(image) <= 65536:
        return False
    kind = struct.unpack_from("<H", image, 16)[0]
    phoff = struct.unpack_from("<Q", image, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 54)
    if (kind, phoff, phentsize, phnum) != (2, 64, 56, 2):
        return False
    code, data = (struct.unpack_from("<IIQQQQQQ", image, at) for at in (64, 120))
    return (code[:4] == (1, 5, 0, 0x40000000) and code[5] >= 176 and code[6] == 4096
            and data[:4] == (1, 6, 4096, 0x40004000) and data[6] == 16384)


def expected(image, runtime, startup, lengths, *, control=None):
    after = [bytes(image), bytearray(runtime), bytearray(startup)]
    calls = []
    if lengths[0] > 65536 or lengths[1:] != [512, 152] or struct.unpack_from("<Q", runtime, 160)[0] != lengths[0]:
        return (-22) & MASK, list(map(bytes, after)), calls
    actual_image = image[:lengths[0]]
    put(after[1], 16, 7)
    put(after[1], 72, struct.unpack_from("<Q", runtime, 72)[0] + 1)
    calls.append("load")
    load_status = admission.reference(actual_image) if control is None else control[0]
    if load_status:
        return load_status, list(map(bytes, after)), calls
    if control is None:
        metadata = images.header_metadata(actual_image)
        entry = struct.unpack_from("<Q", actual_image, 24)[0]
    else:
        entry = control[2]
        metadata = struct.pack("<4Q", entry, 64, 56, 2)
    after[2][:32] = metadata
    calls.append("layout")
    layout_status = (0 if fixed_layout(actual_image) else 8) if control is None else control[1]
    if layout_status:
        return (-8) & MASK, list(map(bytes, after)), calls
    after[2][32:72] = struct.pack("<5Q", 0x40002000, entry, 0x40000040, 56, 2)
    put(after[1], 168, entry)
    return 0, list(map(bytes, after)), calls


def real_cases():
    valid = images.authored_image()
    for code_size in (176, 256, 4096):
        for data_size in (0, 1, 4096):
            for count in (0, 1, MASK):
                yield dict(label=f"valid-{code_size}-{data_size}-count-{count}",
                           image=images.authored_image(code_size, data_size, 0x40000000 + code_size - 1), count=count)
    yield dict(label="maximum-image", image=valid + bytes(65536 - len(valid)))
    for size in (0, 1, 63, 64, 175, 176, 4095, 4096):
        yield dict(label=f"truncated-{size}", image=valid[:size])
    mutations = (
        ("magic", 0, "B", 0), ("class", 4, "B", 1), ("endian", 5, "B", 2),
        ("machine", 18, "H", 183), ("header-size", 52, "H", 63),
        ("ph-size", 54, "H", 55), ("ph-count-zero", 56, "H", 0),
        ("ph-count-too-many", 56, "H", 129), ("ph-offset", 32, "Q", MASK),
        ("entry-null", 24, "Q", 0), ("entry-outside", 24, "Q", 0x40003000),
        ("interpreter", 120, "I", 3), ("writable-executable", 68, "I", 7),
        ("empty-code-memory", 104, "Q", 0), ("code-file-too-large", 96, "Q", 4097),
        ("data-outside-image", 152, "Q", 8193), ("overlapping-pages", 136, "Q", 0x40000000),
        ("dynamic-type", 16, "H", 3), ("data-readonly", 124, "I", 4),
        ("data-memory-small", 160, "Q", 8192), ("data-address", 136, "Q", 0x40005000),
        ("headers-not-covered", 96, "Q", 175), ("code-memory-short", 104, "Q", 4095),
    )
    for label, offset, encoding, value in mutations:
        changed = bytearray(valid)
        struct.pack_into("<" + encoding, changed, offset, value)
        yield dict(label=label, image=bytes(changed))
    for length in (0, 511, 513):
        yield dict(label=f"runtime-shape-{length}", image=valid, lengths=[len(valid), length, 152])
    for length in (0, 151, 153):
        yield dict(label=f"startup-shape-{length}", image=valid, lengths=[len(valid), 512, length])
    yield dict(label="image-too-large-before-read", image=valid, lengths=[65537, 512, 152], declared=65537)
    for declared in (0, len(valid) - 1, len(valid) + 1, MASK):
        yield dict(label=f"acquired-size-mismatch-{declared}", image=valid, declared=declared)
    rng = random.Random(0x48494150524550)
    for index in range(48):
        changed = bytearray(valid)
        offset = rng.randrange(176)
        changed[offset] ^= 1 << rng.randrange(8)
        yield dict(label=f"independent-header-change-{index}", image=bytes(changed), count=rng.getrandbits(64))


DOUBLES = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
static const unsigned char *image;
static unsigned char *runtime, *startup;
static size_t image_bytes;
static uint64_t count, entry;
static uint32_t load_code, layout_code, loads, layouts, bad;
static uint64_t word(const unsigned char *p) { uint64_t x; memcpy(&x,p,8); return x; }
static void store(unsigned char *p,uint64_t x) { memcpy(p,&x,8); }
void configure(const unsigned char *i,size_t n,unsigned char *r,unsigned char *s,
               uint32_t a,uint32_t b,uint64_t e) {
 image=i; image_bytes=n; runtime=r; startup=s; count=word(r+72)+1;
 load_code=a; layout_code=b; entry=e; loads=layouts=bad=0;
}
uint64_t observations(void) { return loads | ((uint64_t)layouts<<16) | ((uint64_t)bad<<32); }
uint32_t native_disk_exec_load(const unsigned char *i,size_t n,unsigned char *m,size_t mn,unsigned char *s,size_t sn) {
 loads++; if(i!=image || n!=image_bytes || m!=startup || mn!=32 || s!=startup+88 || sn!=64 || layouts || word(runtime+16)!=7 || word(runtime+72)!=count) bad++;
 if(!load_code) { store(m,entry); store(m+8,64); store(m+16,56); store(m+24,2); }
 return load_code;
}
uint32_t native_disk_init_elf_layout(const unsigned char *i,size_t n,const unsigned char *m,size_t mn,unsigned char *s,size_t sn) {
 layouts++; if(i!=image || n!=image_bytes || m!=startup || mn!=32 || s!=startup+32 || sn!=40 || loads!=1 || load_code || word(runtime+16)!=7 || word(runtime+72)!=count) bad++;
 if(!layout_code) { store(s,0x40002000); store(s+8,entry); store(s+16,0x40000040); store(s+24,56); store(s+32,2); }
 return layout_code;
}
"""


def invoke(function, case, index, library=None):
    image = case["image"]
    runtime = bytearray((31 * i + index + 7) & 255 for i in range(512))
    startup = bytes((43 * i + index + 11) & 255 for i in range(152))
    lengths = case.get("lengths", [len(image), 512, 152])
    put(runtime, 160, case.get("declared", lengths[0]))
    put(runtime, 72, case.get("count", 0))
    before = [image, bytes(runtime), startup]
    roots = [Root(raw) for raw in before]
    ranges = sorted((C.addressof(r.owner), C.addressof(r.owner) + len(r.owner)) for r in roots)
    assert all(a[1] <= b[0] for a, b in zip(ranges, ranges[1:]))
    control = case.get("control")
    if library is not None:
        library.configure(roots[0].pointer, lengths[0], roots[1].pointer, roots[2].pointer, *control)
    wanted, expected_roots, expected_calls = expected(image, runtime, startup, lengths, control=control)
    result = int(function(*(x for root, length in zip(roots, lengths) for x in (root.pointer, length))))
    actual = [root.read() for root in roots]
    assert result == wanted, (case["label"], result, wanted)
    assert actual == expected_roots, case["label"]
    assert actual[0] == before[0] and actual[2][72:] == before[2][72:]
    calls = None
    if library is not None:
        observed = int(library.observations())
        assert observed >> 32 == 0, (case["label"], observed)
        calls = ["load"] * (observed & 65535) + ["layout"] * ((observed >> 16) & 65535)
        assert calls == expected_calls, (case["label"], calls, expected_calls)
    return dict(label=case["label"], status="PASS", expected=wanted, actual=result,
        controlled_providers=control, expected_calls=expected_calls, instrumented_calls=calls,
        roots_physically_disjoint=True, complete_root_bytes_compared=sum(map(len, actual)),
        before_hex=[raw.hex() for raw in before], after_hex=[raw.hex() for raw in actual],
        guard_bytes_compared=192, declared_lengths=lengths)


def load_function(path):
    library = C.CDLL(str(path))
    function = getattr(library, native.EXPORT)
    function.argtypes, function.restype = [C.c_void_p, C.c_size_t] * 3, C.c_uint64
    parsed = native.elf(Path(path).read_bytes())
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][native.EXPORT]["value"]
    section = parsed["sections"][".text"]
    def reread():
        assert C.string_at(base + section["address"], section["size"]) == section["data"]
    reread()
    return library, function, reread


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    built = native.verify(json.loads(args.native_report.read_bytes()))
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.disk-init-exec-prepare-host.v1", status="FAIL",
        runtime_qualified=False, guest_executions=0, full_linux_acceptance="HOLD",
        native_report=identity(args.native_report), real_coordinator_calls=0, controlled_coordinator_calls=0)
    def save():
        native.write_json(output / "report.json", report)
    try:
        paths = {Path(__file__).resolve(), Path(admission.__file__).resolve(), Path(images.__file__).resolve()}
        report["source_inputs"] = {str(p.relative_to(ROOT)): identity(p) for p in sorted(paths)}
        for name, row in report["source_inputs"].items():
            destination = output / "inputs" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
            assert sha(destination.read_bytes()) == row["sha256"]
        report["tools"] = {name: identity(Path(shutil.which(name)).resolve()) for name in ("cc", "ld")}
        report["tools"]["python"] = identity(Path(sys.executable).resolve())
        library, function, reread_real = load_function(built["shared_library"]["path"])
        src, obj, shared = output / "provider-controls.c", output / "provider-controls.o", output / "caller-controls.so"
        src.write_text(DOUBLES)
        commands = [
            [report["tools"]["cc"]["path"], "-O2", "-fPIC", "-fno-stack-protector", "-c", str(src), "-o", str(obj)],
            [report["tools"]["ld"]["path"], "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), built["caller"]["path"], str(obj)],
        ]
        report["commands"] = []
        for index, argv in enumerate(commands):
            if index == 1:
                paths = [built["caller"]["path"], str(obj)]
                hashes = [built["caller"]["object_sha256"], sha(obj.read_bytes())]
                with native.prior.sealed_objects(paths, hashes) as sealed:
                    argv = argv[:-2] + sealed["paths"]
                    result = subprocess.run(argv, capture_output=True, timeout=60,
                                            pass_fds=sealed["descriptors"])
                    native.prior.verify_originals(paths, sealed["payloads"])
                    report["controlled_link_sealed_inputs"] = dict(object_sha256=sealed["sha256"],
                                                                    seals=sealed["seals"])
            else:
                result = subprocess.run(argv, capture_output=True, timeout=60)
            for stream in ("stdout", "stderr"):
                (output / f"command-{index}.{stream}").write_bytes(getattr(result, stream))
            report["commands"].append(dict(argv=list(map(str, argv)), returncode=result.returncode,
                stdout=identity(output / f"command-{index}.stdout"), stderr=identity(output / f"command-{index}.stderr")))
            assert result.returncode == 0, result.stderr
        controlled, control_function, reread_control = load_function(shared)
        controlled.configure.argtypes = [C.c_void_p, C.c_size_t, C.c_void_p, C.c_void_p, C.c_uint32, C.c_uint32, C.c_uint64]
        controlled.configure.restype = None
        controlled.observations.argtypes, controlled.observations.restype = [], C.c_uint64
        rows = []
        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8") as trace:
            for index, case in enumerate(real_cases()):
                row = invoke(function, case, index)
                rows.append(row)
                trace.write(json.dumps(row, sort_keys=True) + "\n")
                report["real_coordinator_calls"] += 1
            image = images.authored_image()
            for load_status in (0, 1, 2, 13, 32, 0x7fffffff, 0x80000000, 0xfffffffe, 0xffffffff):
                for layout_status in (0, 1, 2, 8, 0xffffffff):
                    for count in (0, MASK):
                        case = dict(label=f"controlled-{load_status}-{layout_status}-{count}", image=image,
                            count=count, control=(load_status, layout_status, 0x1234567887654321))
                        row = invoke(control_function, case, len(rows), controlled)
                        rows.append(row)
                        trace.write(json.dumps(row, sort_keys=True) + "\n")
                        report["controlled_coordinator_calls"] += 1
        reread_real(); reread_control()
        native.verify(built)
        assert identity(args.native_report) == report["native_report"]
        for name, row in report["source_inputs"].items():
            assert identity(ROOT / name) == row and sha((output / "inputs" / name).read_bytes()) == row["sha256"]
        for row in report["tools"].values():
            assert identity(row["path"]) == row
        real = [row for row in rows if row["controlled_providers"] is None]
        report.update(status="PASS", native_calls=len(rows), successful_real_cases=sum(row["actual"] == 0 for row in real),
            real_load_refusals=sum(0 < row["actual"] < 33 for row in real),
            real_layout_refusals=sum(row["actual"] == MASK - 7 for row in real),
            shape_or_size_refusals=sum(row["actual"] == MASK - 21 for row in real),
            real_expected_provider_entries={name: sum(name in row["expected_calls"] for row in real)
                                           for name in ("load", "layout")},
            controlled_instrumented_provider_entries={name: sum(name in row["instrumented_calls"] for row in rows
                                                               if row["instrumented_calls"] is not None)
                                                     for name in ("load", "layout")},
            complete_root_bytes_compared=sum(row["complete_root_bytes_compared"] for row in rows),
            full_u32_load_statuses_preserved=True, layout_statuses_mapped_to_enoexec=True,
            complete_roots_and_guards_compared=True, all_source_tool_and_native_inputs_reread=True,
            complete_loaded_text_unchanged=True, original_provider_objects_preserved=True,
            trace=identity(output / "calls.jsonl.gz"), controlled_library=identity(shared), controlled_source=identity(src))
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save()
    print(json.dumps({name: report[name] for name in ("status", "native_calls", "real_coordinator_calls",
        "controlled_coordinator_calls", "successful_real_cases", "real_load_refusals", "real_layout_refusals", "shape_or_size_refusals")}))


if __name__ == "__main__":
    main()
