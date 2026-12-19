#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Recover two immutable inputs as ordinary data after temporary storage loss.
No archived tool, compiler, native object, disassembler or guest is executed.
"""
import base64
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import traceback

ROOT = "/tmp/heptakernel-8180-f12-data-recovery-root-02"
MANIFEST = "aea4dd7cd24c15e39ddf8b2427b55eecf372271e"
LIMIT = 16 * 1024 * 1024
WANTED = {
    "pairs/stack_bounded_dispatch/input.hepta":
        ("stack-source.data", "d4de068775008199b30699cd89f756220d5b8f6a", 85613),
    "pairs/stack_bounded_dispatch/output-1":
        ("stack-object.data", "ee8035b0ebab314f02a2bfa7f262f80721dd24bd", 73120),
}

def need(value, why):
    if not value:
        raise ValueError(why)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def read(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= LIMIT, "bounded regular input")
        chunks, n = [], 0
        while True:
            b = os.read(fd, min(65536, LIMIT + 1 - n))
            if not b:
                break
            chunks.append(b)
            n += len(b)
            need(n <= LIMIT, "growing input")
        after = os.fstat(fd)
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(fields(before) == fields(after) and n == before.st_size, "unstable input")
        return b"".join(chunks)
    finally:
        os.close(fd)

def same(raw, expected):
    got = identity(raw)
    need(all(got[k] == expected[k] for k in ("bytes", "sha256", "git_blob")), "complete input digest")
    return got

def unique(items):
    out = {}
    for k, v in items:
        need(k not in out, "duplicate JSON key")
        out[k] = v
    return out

def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode("ascii")

def write_new(path, raw):
    need(len(raw) <= LIMIT, "bounded output")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as f:
        need(f.write(raw) == len(raw), "short write")
        f.flush()
        os.fsync(f.fileno())
    need(read(path) == raw and stat.S_IMODE(os.stat(path, follow_symlinks=False).st_mode) == 0o600,
         "whole output readback and ordinary data mode")
    return identity(raw)

def run(output):
    method = read(os.path.abspath(__file__))
    manifest_raw = read(ROOT + "/inputs/archive-manifest.json")
    need(identity(manifest_raw)["git_blob"] == MANIFEST, "fixed complete manifest")
    m = json.loads(manifest_raw, object_pairs_hook=unique)
    need(m["original_file_count"] == 138 and m["original_file_bytes"] == 11948578, "original inventory")
    need(len(m["parts"]) == 16, "exact complete original part count")
    raw_inputs = {"archive-manifest.json": manifest_raw}
    pieces = []
    for index, p in enumerate(m["parts"], 1):
        name = "original-next-nine-pairs.tar.gz.part-" + str(index).zfill(4) + ".b64"
        need(p["path"] == name, "exact original part order")
        raw = read(ROOT + "/inputs/" + name)
        same(raw, p)
        need(re.fullmatch(rb"[A-Za-z0-9+/=]+\n", raw) is not None, "canonical original base64")
        pieces.append(raw[:-1])
        raw_inputs[name] = raw
    compressed = base64.b64decode(b"".join(pieces), validate=True)
    same(compressed, m["archive"])
    with gzip.GzipFile(fileobj=io.BytesIO(compressed), mode="rb") as z:
        tar = z.read(LIMIT + 1)
        need(len(tar) <= LIMIT and z.read(1) == b"", "bounded complete gzip")
    indexed = {f["path"]: f for f in m["files"]}
    need(len(indexed) == len(m["files"]) == 138, "unique original membership")
    selected, observed = {}, []
    with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as tf:
        members = tf.getmembers()
        need(len(members) == 138 and {f.name for f in members} == set(indexed),
             "complete exact original tar membership")
        for item in members:
            want = indexed[item.name]
            need(item.isfile() and item.mode == 0o600 and item.size == want["bytes"],
                 "regular data-only archived member")
            f = tf.extractfile(item)
            need(f is not None, "regular member stream")
            data = f.read(item.size + 1)
            need(len(data) == item.size, "complete member stream")
            same(data, want)
            observed.append({"path": item.name, **identity(data)})
            if item.name in WANTED:
                selected[item.name] = data
    need(len(selected) == 2 and sum(x["bytes"] for x in observed) == 11948578,
         "complete original member byte count and selected data")
    outputs = []
    for name, (destination, expected, size) in WANTED.items():
        raw = selected[name]
        need(len(raw) == size and identity(raw)["git_blob"] == expected, "fixed desired input")
        path = output + "/" + destination
        outputs.append({"original_member": name, "path": path, **write_new(path, raw), "mode": "0600"})
    for name, raw in raw_inputs.items():
        need(read(ROOT + "/inputs/" + name) == raw, "whole input postread")
    need(read(os.path.abspath(__file__)) == method, "method postread")
    report = {
        "schema": "heptakernel.f12-immutable-data-recovery.v1",
        "status": "COMPLETE_ORIGINAL_ARCHIVE_READ_TWO_DATA_INPUTS_RECOVERED",
        "method": identity(method),
        "inputs": {k: identity(v) for k, v in raw_inputs.items()},
        "archive": identity(compressed), "decompressed_tar": identity(tar),
        "complete_members": observed, "member_count": 138, "member_bytes": 11948578,
        "recovered": outputs, "complete_postreads_equal": True,
        "actions": {"old_producer_calls": 0, "compiler_calls": 0, "target_calls": 0,
                    "object_loading": 0, "disassembler_calls": 0, "guest_calls": 0},
        "qualification": "Data custody only. Original producer results are not reproduced or reclassified."
    }
    rid = write_new(output + "/recovery-report.json", encoded(report))
    print(json.dumps({"status": report["status"], "report": rid, "recovered": outputs,
                      "member_count": 138, "target_calls": 0}, sort_keys=True))

if __name__ == "__main__":
    need(sys.implementation.name == "cpython" and sys.platform == "linux" and
         sys.flags.isolated == 1 and sys.flags.ignore_environment == 1 and
         sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1 and
         sys.flags.optimize == 0 and __debug__, "CPython -I -S -B no optimization")
    out = ROOT + "/data-01"
    os.mkdir(out, 0o700)
    try:
        run(out)
    except BaseException as error:
        try:
            write_new(out + "/failure.json", encoded({"status": "FAIL", "error": str(error),
                      "traceback": traceback.format_exc(), "partial_outputs_not_authoritative": True}))
        except BaseException:
            pass
        raise
