#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check memory-admission sequencing and retain compressed complete roots.

Real calls use an independent interval oracle plus a direct call to the
unchanged provider. Controlled imports separately check entry order, exact
views, complete u64 statuses and counter wrapping. Content-addressed blobs
preserve complete guarded allocations without repeated multi-MiB hex strings.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Memory-admit qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import disk_init_memory_admit_build_support as native
import test_disk_boot_memory as reference

MASK = (1 << 64) - 1
LOW_BYTES, STARTUP_BYTES, WORK_AT, WORK_BYTES = 1048576, 184240, 167856, 16384
PHASE_AT, COUNT_AT, STATUS_AT, RSP_AT = 48, 160, 168, 264
UNTOUCHED = ((0, 48), (56, 104), (176, 167680))
sha, identity = native.sha, native.identity


def word(raw, at):
    return struct.unpack_from("<Q", raw, at)[0]


def put(raw, at, value):
    struct.pack_into("<Q", raw, at, value & MASK)


class BlobStore:
    def __init__(self, output):
        self.output, self.rows = output, {}
        (output / "blobs").mkdir()

    def put(self, raw):
        digest = sha(raw)
        if digest not in self.rows:
            path = self.output / "blobs" / (digest + ".gz")
            path.write_bytes(gzip.compress(raw, compresslevel=6, mtime=0))
            self.rows[digest] = dict(bytes=len(raw), compressed=identity(path))
        else:
            assert self.rows[digest]["bytes"] == len(raw)
        return dict(sha256=digest, bytes=len(raw))

    def finish(self):
        path = self.output / "blob-index.json"
        native.write_json(path, dict(schema="heptakernel.complete-guarded-root-blobs.v1", blobs=self.rows))
        return dict(index=identity(path), objects=len(self.rows),
            original_bytes=sum(row["bytes"] for row in self.rows.values()),
            compressed_bytes=sum(row["compressed"]["bytes"] for row in self.rows.values()))


class Root:
    def __init__(self, payload, role):
        self.prefix, self.suffix = bytes([0x51 + role]) * 32, bytes([0xa1 + role]) * 32
        self.before = self.prefix + bytes(payload) + self.suffix
        self.owner = C.create_string_buffer(self.before, len(self.before))
        self.pointer = C.addressof(self.owner) + 32

    def read(self):
        raw = self.owner.raw
        assert raw[:32] == self.prefix and raw[-32:] == self.suffix
        return raw[32:-32]

    def record(self, blobs):
        self.read()
        return dict(before=blobs.put(self.before), after=blobs.put(self.owner.raw), payload_bytes=len(self.before) - 64)


def startup(request, work, count=9, marker=17):
    assert len(request) == 32 and len(work) == WORK_BYTES
    pattern = bytes((i * 17 + marker) & 255 for i in range(256))
    raw = bytearray((pattern * ((STARTUP_BYTES + 255) // 256))[:STARTUP_BYTES])
    raw[:32], raw[WORK_AT:] = request, work
    raw[WORK_AT:WORK_AT + 32] = b"\xa5" * 32
    for at, value in ((PHASE_AT, 0xfedcba9800000007), (COUNT_AT, count),
                      (STATUS_AT, 0xdeadbeef01234567), (RSP_AT, 0x923456780043d000)):
        put(raw, at, value)
    return bytes(raw)


def fixture(label, *, count=9, marker=17, **kwargs):
    low, extra, work = reference.convert(*reference.legacy_fixture(**kwargs))
    return dict(label=label, before=[low, extra, startup(work[:32], work, count, marker)])


def changed(case, label, root, at, value, fmt="<Q"):
    before = list(case["before"])
    raw = bytearray(before[root])
    struct.pack_into(fmt, raw, at, value)
    before[root] = bytes(raw)
    return dict(label=label, before=before)


def real_cases():
    variants = (
        ("ordinary", {}), ("extended-map", dict(extended=True)),
        ("unordered-map", dict(extended=True, rows=[(0x800000, 0x7800000, 1, 1), (0, 0xa0000, 1, 1), (0x100000, 0x400000, 1, 1), (0x400000, 0x400000, 1, 1)])),
        ("disabled-exclusion", dict(extended=True, rows=[(0, 0x8000000, 1, 1), (0x400000, 4096, 2, 0)])),
        ("metadata-window-end", dict(info=0xa0000 - 116)),
        ("minimum-kernel", dict(kernel_end=0x101000)),
        ("empty-extra-window", dict(kernel_end=0x5df000)),
        ("safe-module", dict(modules=[(0x1000000, 0x1000100, b"ordinary")])),
        ("maximum-modules", dict(modules=[(0x1000000 + i * 4096, 0x1000080 + i * 4096, str(i).encode()) for i in range(64)])),
        ("maximum-string", dict(command=b"x" * 4095)),
        ("maximum-map", dict(extended=True, rows=[(0, 0x8000000, 1, 1)] * 128)),
        ("too-many-map-rows", dict(rows=[(0, 0x8000000, 1, 1)] * 129)),
        ("extra-ram-gap", dict(rows=[(0, 0x340000, 1, 1), (0x341000, 0x8000000 - 0x341000, 1, 1)])),
        ("extra-reserved", dict(extended=True, rows=[(0, 0x8000000, 1, 1), (0x340000, 4096, 2, 1)])),
        ("module-kernel-collision", dict(modules=[(0x200000, 0x200001, None)])),
        ("zero-size-map-row", dict(rows=[(0, 0x8000000, 1, 1), (0xf0000000, 0, 2, 1)])),
        ("overflow-map-row", dict(rows=[(0, 0x8000000, 1, 1), (MASK, 2, 2, 1)])),
    )
    for i, (label, args) in enumerate(variants):
        row = fixture(label, count=MASK if i % 3 == 0 else i + 7, marker=i + 1, **args)
        row["replay"] = label in ("ordinary", "empty-extra-window")
        yield row
    base = fixture("base")
    for label, at, value in (
        ("wrong-request-magic", 0, 0), ("wrong-kernel-base", 16, 0x101000),
        ("unaligned-kernel-end", 24, 0x300001), ("kernel-beyond-window", 24, 0x5e0000),
        ("empty-kernel", 24, 0x100000), ("info-below-window", 8, 0xffc),
        ("info-unaligned", 8, 0x1001), ("info-crosses-window", 8, 0xa0000 - 112),
    ):
        yield changed(base, label, 2, at, value)
    for label, at, value in (("missing-mmap-flag", 0x1000, 0), ("unsupported-handoff", 0x1000, 192),
        ("empty-map", 0x102c, 0), ("oversized-map", 0x102c, 3585),
        ("map-outside-window", 0x1030, 0xa0000), ("truncated-map-record", 0x102c, 47)):
        yield changed(base, label, 0, at, value, "<I")
    for receipt_at in (0, 7, 8, 31, 32, 63, 64, 95, 96, 119, 120, 127):
        yield changed(base, f"busy-receipt-{receipt_at}", 2, WORK_AT + 32 + receipt_at, 1, "<B")
    busy = changed(base, "busy-before-bad-request-and-extra", 2, WORK_AT + 32, 1, "<B")
    busy = changed(busy, busy["label"], 2, 0, 0)
    busy["before"][1] = b""
    yield busy
    for length in (0, len(base["before"][1]) - 1, len(base["before"][1]) + 1, MASK):
        yield dict(label=f"extra-length-{length}", before=base["before"], lengths=[LOW_BYTES, length, STARTUP_BYTES])
    high = fixture("high-command-loader-modules", modules=[(0x1000000, 0x1001000, b"module")], command=b"disk-init=1", loader=b"fixture")
    lo, hi, state = map(bytearray, high["before"])
    end, cursor = word(state, 24), 0
    for at in (0x1010, 0x1040, 0x3008):
        pointer = struct.unpack_from("<I", lo, at)[0]
        payload = lo[pointer:lo.index(0, pointer) + 1]
        hi[cursor:cursor + len(payload)] = payload
        struct.pack_into("<I", lo, at, end + cursor)
        cursor += len(payload) + 16
    hi[0x8000:0x8010] = lo[0x3000:0x3010]
    struct.pack_into("<I", lo, 0x1018, end + 0x8000)
    high["before"] = list(map(bytes, (lo, hi, state)))
    yield high
    for root, wanted in ((0, LOW_BYTES), (2, STARTUP_BYTES)):
        for length in (0, wanted - 1, wanted + 1, wanted + (1 << 32), MASK):
            lengths = list(map(len, base["before"]))
            lengths[root] = length
            yield dict(label=f"outer-root-{root}-length-{length}", before=base["before"], lengths=lengths)


DOUBLES = r"""
#include <stdint.h>
#include <stddef.h>
#include <string.h>
static const unsigned char *low, *extra;
static unsigned char *startup;
static size_t extra_bytes;
static uint64_t previous_count, previous_status, previous_rsp, code;
static unsigned char request[32];
static uint32_t calls, bad;
static uint64_t word(const unsigned char *p) { uint64_t v; memcpy(&v,p,8); return v; }
void configure(const unsigned char *l,const unsigned char *e,unsigned char *s,size_t n,uint64_t result) {
 low=l; extra=e; startup=s; extra_bytes=n; code=result; calls=bad=0;
 previous_count=word(s+160); previous_status=word(s+168); previous_rsp=word(s+264); memcpy(request,s,32);
}
uint64_t observations(void) { return calls | ((uint64_t)bad<<32); }
uint64_t native_disk_boot_memory(const unsigned char *l,size_t ln,const unsigned char *e,size_t en,unsigned char *w,size_t wn) {
 calls++;
 if(l!=low || ln!=1048576 || e!=extra || en!=extra_bytes || w!=startup+167856 || wn!=16384 ||
    word(startup+48)!=1 || word(startup+160)!=previous_count+1 || word(startup+168)!=previous_status ||
    word(startup+264)!=previous_rsp || memcmp(startup,request,32) || memcmp(w,request,32)) bad++;
 w[160]=0xa1; w[16383]=0xb2;
 return code;
}
"""


def load_function(path, name):
    library = C.CDLL(str(path))
    function = getattr(library, name)
    function.argtypes, function.restype = [C.c_void_p, C.c_size_t] * 3, C.c_uint64
    parsed = native.elf(Path(path).read_bytes())
    base = C.cast(function, C.c_void_p).value - parsed["symbols"][name]["value"]
    section = parsed["sections"][".text"]
    def reread():
        assert C.string_at(base + section["address"], section["size"]) == section["data"]
    reread()
    return library, function, reread


def roots_for(payloads):
    roots = [Root(raw, i) for i, raw in enumerate(payloads)]
    spans = sorted((C.addressof(root.owner), C.addressof(root.owner) + len(root.owner)) for root in roots)
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    return roots


def arguments(roots, lengths):
    return tuple(part for root, length in zip(roots, lengths, strict=True) for part in (root.pointer, length))


def invoke(function, provider, case, stream, blobs, control_library=None):
    before = list(case["before"])
    lengths = case.get("lengths", list(map(len, before)))
    shape_ok = lengths[0] == LOW_BYTES and lengths[2] == STARTUP_BYTES
    control = case.get("control")
    expected = [before[0], before[1], bytearray(before[2])]
    baseline_records = baseline_status = independent_status = None
    direct_calls = 0
    if shape_ok:
        put(expected[2], PHASE_AT, 1)
        put(expected[2], COUNT_AT, word(before[2], COUNT_AT) + 1)
        copied = bytearray(before[2][WORK_AT:])
        copied[:32] = before[2][:32]
        if control is None:
            if lengths[1] != len(before[1]):
                # Declared extra size is rejected before reads, after the
                # receipt-empty check. Full-width lengths need no giant buffer.
                independent_status = (-16 if any(copied[32:160]) else -22) & MASK
                receipt = canonical = None
            else:
                independent_status, receipt, canonical = reference.reference(before[0], before[1], bytes(copied))
            direct = roots_for((before[0], before[1], copied))
            baseline_status = int(provider(*arguments(direct, (LOW_BYTES, lengths[1], WORK_BYTES))))
            direct_calls = 1
            assert baseline_status == independent_status, (case["label"], "provider oracle", baseline_status, independent_status)
            assert direct[0].read() == before[0] and direct[1].read() == before[1]
            work_after = direct[2].read()
            assert work_after[:32] == bytes(copied[:32])
            if baseline_status == 0:
                assert work_after[32:160] == receipt
                assert work_after[3800:3800 + len(canonical)] == canonical
                assert work_after[6896:6896 + len(canonical)] == canonical
            elif not any(copied[32:160]):
                assert work_after[32:160] == bytes(128)
            if any(copied[32:160]):
                assert work_after == bytes(copied)
            baseline_records = [root.record(blobs) for root in direct]
            expected[2][WORK_AT:] = work_after
            code = baseline_status
        else:
            copied[160], copied[16383] = 0xa1, 0xb2
            expected[2][WORK_AT:] = copied
            code = control
        put(expected[2], STATUS_AT, code)
    else:
        code = (-22) & MASK
    roots = roots_for(before)
    if control_library is not None:
        control_library.configure(*(root.pointer for root in roots), lengths[1], control)
    actual = int(function(*arguments(roots, lengths)))
    after = [root.read() for root in roots]
    assert actual == code, (case["label"], actual, code)
    assert after == list(map(bytes, expected)), (case["label"], "complete roots")
    for at, size in UNTOUCHED:
        assert after[2][at:at + size] == before[2][at:at + size]
    entries = None
    if control_library is not None:
        observations = int(control_library.observations())
        assert observations >> 32 == 0, (case["label"], "entry order/views", observations)
        entries = observations & 0xffffffff
        assert entries == int(shape_ok)
    row = dict(label=case["label"], status="PASS", actual=actual, expected=code,
        controlled_provider_status=control, declared_lengths=lengths,
        independent_status=independent_status, direct_provider_status=baseline_status,
        direct_provider_calls=direct_calls, expected_provider_entries=int(shape_ok),
        instrumented_provider_entries=entries, exact_root_bytes=sum(map(len, after)),
        exact_guard_bytes=192 + 192 * direct_calls,
        untouched_startup_bytes=sum(size for _, size in UNTOUCHED),
        copied_request_before_provider=shape_ok, complete_provider_work_compared=bool(direct_calls),
        roots=[root.record(blobs) for root in roots], direct_provider_roots=baseline_records)
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    return {k: v for k, v in row.items() if k not in ("roots", "direct_provider_roots")}, after


def verify_saved(report):
    """Read back every complete allocation and every saved actual observation."""
    assert report["status"] == "PASS"
    assert identity(report["trace"]["path"]) == report["trace"]
    index_id = report["blobs"]["index"]
    assert identity(index_id["path"]) == index_id
    index = json.loads(Path(index_id["path"]).read_bytes())
    assert index["schema"] == "heptakernel.complete-guarded-root-blobs.v1"
    assert len(index["blobs"]) == report["blobs"]["objects"]
    assert sum(v["bytes"] for v in index["blobs"].values()) == report["blobs"]["original_bytes"]
    assert sum(v["compressed"]["bytes"] for v in index["blobs"].values()) == report["blobs"]["compressed_bytes"]
    for digest, entry in index["blobs"].items():
        item = entry["compressed"]
        assert identity(item["path"]) == item
        raw = gzip.decompress(Path(item["path"]).read_bytes())
        assert len(raw) == entry["bytes"] and sha(raw) == digest

    def payload(ref, role):
        item = index["blobs"][ref["sha256"]]
        raw = gzip.decompress(Path(item["compressed"]["path"]).read_bytes())
        assert len(raw) == ref["bytes"] == item["bytes"] and sha(raw) == ref["sha256"]
        assert raw[:32] == bytes([0x51 + role]) * 32 and raw[-32:] == bytes([0xa1 + role]) * 32
        return raw[32:-32]

    calls = direct_calls = root_bytes = guard_bytes = 0
    with gzip.open(report["trace"]["path"], "rt") as stream:
        for i, line in enumerate(stream):
            row = json.loads(line)
            roots, baseline = row.pop("roots"), row.pop("direct_provider_roots")
            assert row == report["cases"][i]
            before = [payload(root["before"], role) for role, root in enumerate(roots)]
            after = [payload(root["after"], role) for role, root in enumerate(roots)]
            assert [len(raw) for raw in before] == [len(raw) for raw in after] == [root["payload_bytes"] for root in roots]
            expected = [before[0], before[1], bytearray(before[2])]
            shape_ok = row["declared_lengths"][0] == LOW_BYTES and row["declared_lengths"][2] == STARTUP_BYTES
            assert row["expected_provider_entries"] == int(shape_ok)
            if shape_ok:
                put(expected[2], PHASE_AT, 1)
                put(expected[2], COUNT_AT, word(before[2], COUNT_AT) + 1)
                copied = bytearray(before[2][WORK_AT:])
                copied[:32] = before[2][:32]
                if row["controlled_provider_status"] is None:
                    assert baseline is not None
                    baseline_before = [payload(root["before"], role) for role, root in enumerate(baseline)]
                    baseline_after = [payload(root["after"], role) for role, root in enumerate(baseline)]
                    assert baseline_before == [before[0], before[1], bytes(copied)]
                    assert baseline_after[:2] == before[:2] and baseline_after[2][:32] == copied[:32]
                    if row["declared_lengths"][1] == len(before[1]):
                        code, receipt, canonical = reference.reference(before[0], before[1], bytes(copied))
                        if code == 0:
                            assert baseline_after[2][32:160] == receipt
                            assert baseline_after[2][3800:3800 + len(canonical)] == canonical
                            assert baseline_after[2][6896:6896 + len(canonical)] == canonical
                    else:
                        code = (-16 if any(copied[32:160]) else -22) & MASK
                    assert code == row["independent_status"] == row["direct_provider_status"]
                    if any(copied[32:160]):
                        assert baseline_after[2] == bytes(copied)
                    elif code:
                        assert baseline_after[2][32:160] == bytes(128)
                    expected[2][WORK_AT:] = baseline_after[2]
                    direct_calls += 1
                else:
                    assert baseline is None and row["instrumented_provider_entries"] == 1
                    code = row["controlled_provider_status"]
                    copied[160], copied[16383] = 0xa1, 0xb2
                    expected[2][WORK_AT:] = copied
                put(expected[2], STATUS_AT, code)
            else:
                assert baseline is None and row["direct_provider_calls"] == 0
                if row["controlled_provider_status"] is not None:
                    assert row["instrumented_provider_entries"] == 0
                code = (-22) & MASK
            assert row["actual"] == row["expected"] == code
            assert after == list(map(bytes, expected))
            assert row["exact_root_bytes"] == sum(map(len, after))
            assert row["direct_provider_calls"] == int(baseline is not None)
            assert row["exact_guard_bytes"] == 192 * (1 + int(baseline is not None))
            for at, size in UNTOUCHED:
                assert before[2][at:at + size] == after[2][at:at + size]
            calls += 1
            root_bytes += row["exact_root_bytes"]
            guard_bytes += row["exact_guard_bytes"]
    assert calls == len(report["cases"]) == report["coordinator_calls"]
    assert direct_calls == report["direct_original_provider_calls"]
    assert root_bytes == report["exact_coordinator_root_bytes"] and guard_bytes == report["exact_guard_bytes"]
    return dict(status="PASS", coordinator_observations=calls, direct_provider_observations=direct_calls,
                complete_root_bytes=root_bytes, complete_guard_bytes=guard_bytes,
                new_native_executions=0, new_guest_executions=0, every_blob_hash_read_back=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-report", type=Path)
    args = parser.parse_args()
    if args.verify_report is not None:
        assert args.native_report is None and args.output is None
        print(json.dumps(verify_saved(json.loads(args.verify_report.read_bytes())), sort_keys=True))
        return
    assert args.native_report is not None and args.output is not None
    built = native.verify(json.loads(args.native_report.read_bytes()))
    old = json.loads(Path(built["predecessor"]["provider_report"]["path"]).read_bytes())
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.disk-init-memory-admit-host.v1", status="FAIL",
        runtime_qualified=False, guest_executions=0, full_linux_acceptance="HOLD",
        native_report=identity(args.native_report), original_provider_library=old["shared_library"], commands=[])
    try:
        paths = {Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            filename = getattr(module, "__file__", None)
            if filename:
                path = Path(filename).resolve()
                if path.is_relative_to(ROOT) and path.is_file():
                    paths.add(path)
        report["source_inputs"] = {str(path.relative_to(ROOT)): identity(path) for path in sorted(paths)}
        for name, row in report["source_inputs"].items():
            destination = output / "inputs" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
            assert sha(destination.read_bytes()) == row["sha256"]
        report["tools"] = {name: identity(Path(shutil.which(name)).resolve()) for name in ("cc", "ld")}
        report["tools"]["python"] = identity(Path(sys.executable).resolve())
        real_library, function, reread_real = load_function(built["shared_library"]["path"], native.EXPORT)
        old_library, provider, reread_old = load_function(old["shared_library"]["path"], native.memory.MEMORY_EXPORT)
        src, obj, shared = output / "provider-control.c", output / "provider-control.o", output / "caller-control.so"
        src.write_text(DOUBLES)
        commands = [
            [report["tools"]["cc"]["path"], "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC", "-fno-stack-protector", "-c", str(src), "-o", str(obj)],
            [report["tools"]["ld"]["path"], "-shared", "-Bsymbolic", "-z", "noexecstack", "-o", str(shared), built["caller"]["path"], str(obj)],
        ]
        for i, argv in enumerate(commands):
            if i == 1:
                inputs = [built["caller"]["path"], str(obj)]
                hashes = [built["caller"]["object_sha256"], sha(obj.read_bytes())]
                with native.prior.sealed_objects(inputs, hashes) as sealed:
                    argv = argv[:-2] + sealed["paths"]
                    completed = subprocess.run(argv, capture_output=True, timeout=60, pass_fds=sealed["descriptors"])
                    native.prior.verify_originals(inputs, sealed["payloads"])
                    report["controlled_link_sealed_inputs"] = dict(object_sha256=sealed["sha256"], seals=sealed["seals"])
            else:
                completed = subprocess.run(argv, capture_output=True, timeout=60)
            for channel in ("stdout", "stderr"):
                (output / f"command-{i}.{channel}").write_bytes(getattr(completed, channel))
            report["commands"].append(dict(argv=list(map(str, argv)), returncode=completed.returncode,
                stdout=identity(output / f"command-{i}.stdout"), stderr=identity(output / f"command-{i}.stderr")))
            assert completed.returncode == 0, completed.stderr
        controlled, control_function, reread_control = load_function(shared, native.EXPORT)
        controlled.configure.argtypes = [C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t, C.c_uint64]
        controlled.configure.restype = None
        controlled.observations.argtypes, controlled.observations.restype = [], C.c_uint64
        rows, blobs = [], BlobStore(output)
        with gzip.open(output / "calls.jsonl.gz", "wt", encoding="utf-8") as stream:
            for case in real_cases():
                row, after = invoke(function, provider, case, stream, blobs)
                rows.append(row)
                if case.get("replay"):
                    assert row["actual"] == 0
                    row, _ = invoke(function, provider, dict(label=case["label"]+"-replay",before=after), stream, blobs)
                    assert row["actual"] == (-16) & MASK
                    rows.append(row)
            base = fixture("control-base")
            statuses = (0,1,8,0xffffffff,0x100000000,0x8000000000000000,0xdeadbeef01234567,MASK-21,MASK-15,MASK)
            for status in statuses:
                for count in (0,7,MASK):
                    for extra_size in (0,1,len(base["before"][1]),MASK):
                        case = changed(base,f"controlled-{status}-{count}-{extra_size}",2,COUNT_AT,count)
                        case.update(control=status,lengths=[LOW_BYTES,extra_size,STARTUP_BYTES])
                        row,_ = invoke(control_function,None,case,stream,blobs,controlled)
                        rows.append(row)
            for root,wanted in ((0,LOW_BYTES),(2,STARTUP_BYTES)):
                for length in (0,wanted-1,wanted+1,wanted+(1<<32),MASK):
                    lengths = list(map(len,base["before"]))
                    lengths[root] = length
                    case = dict(label=f"controlled-shape-{root}-{length}",before=base["before"],lengths=lengths,control=0)
                    row,_ = invoke(control_function,None,case,stream,blobs,controlled)
                    rows.append(row)
        reread_real(); reread_old(); reread_control()
        native.verify(built)
        assert identity(args.native_report) == report["native_report"]
        assert identity(old["shared_library"]["path"]) == old["shared_library"]
        for name,row in report["source_inputs"].items():
            assert identity(ROOT/name) == row and sha((output/"inputs"/name).read_bytes()) == row["sha256"]
        for row in report["tools"].values():
            assert identity(row["path"]) == row
        real = [row for row in rows if row["controlled_provider_status"] is None]
        controls = [row for row in rows if row["controlled_provider_status"] is not None]
        direct_calls = sum(row["direct_provider_calls"] for row in rows)
        report.update(status="PASS",coordinator_calls=len(rows),real_coordinator_calls=len(real),
            controlled_coordinator_calls=len(controls),direct_original_provider_calls=direct_calls,
            explicit_hia_entry_invocations=len(rows)+direct_calls,
            successful_real_cases=sum(row["actual"]==0 for row in real),
            real_provider_refusals=sum(row["direct_provider_status"] not in (None,0) for row in real),
            real_shape_refusals=sum(row["expected_provider_entries"]==0 for row in real),
            replay_refusals=sum(row["label"].endswith("-replay") for row in real),
            controlled_instrumented_provider_entries=sum(row["instrumented_provider_entries"] for row in controls),
            exact_coordinator_root_bytes=sum(row["exact_root_bytes"] for row in rows),
            exact_provider_work_bytes=direct_calls*WORK_BYTES,
            exact_guard_bytes=sum(row["exact_guard_bytes"] for row in rows),
            exact_untouched_startup_bytes=sum(row["untouched_startup_bytes"] for row in rows),
            original_four_provider_objects_preserved=True,complete_loaded_text_unchanged=True,
            all_sources_tools_and_native_inputs_reread=True,source_and_runtime_scope="component host qualification only",
            trace=identity(output/"calls.jsonl.gz"),blobs=blobs.finish(),
            controlled_library=identity(shared),controlled_source=identity(src),cases=rows)
        report["retained_observations_readback"] = verify_saved(report)
    except BaseException as error:
        report.update(status="FAIL",error=repr(error))
        raise
    finally:
        native.write_json(output/"report.json",report)
    print(json.dumps({name:report[name] for name in ("status","coordinator_calls","real_coordinator_calls",
        "controlled_coordinator_calls","direct_original_provider_calls","successful_real_cases",
        "real_provider_refusals","real_shape_refusals","exact_coordinator_root_bytes","blobs")},sort_keys=True))


if __name__ == "__main__":
    main()
