#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small synthetic data-only rejection controls for the pinned CAS32 restore."""
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("CAS32 restore controls require assertions")
import argparse
import copy
import hashlib
import importlib.util
import io
import json
import lzma
import pathlib
import tarfile

EXPECTED_RESTORER = "f72e6026de950703c4850312b6803b0522100d31"

def blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--restorer", type=pathlib.Path, required=True)
    p.add_argument("--output", type=pathlib.Path, required=True)
    a = p.parse_args()
    raw = a.restorer.read_bytes()
    assert blob(raw) == EXPECTED_RESTORER
    assert a.output.is_absolute() and not a.output.exists()
    a.output.mkdir(mode=0o700)
    spec = importlib.util.spec_from_file_location("_restore_data_controls", a.restorer)
    r = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(a.restorer), "exec", dont_inherit=True), r.__dict__)
    results = []
    data = b"owned-data\0\x00\xff\n"
    files = {"owned/data": dict(r.identity(data), mode=0o400)}
    dirs = {"owned": 0o500}
    entries = [("owned", tarfile.DIRTYPE, b"", 0o500, ""),
               ("owned/data", tarfile.REGTYPE, data, 0o400, "")]

    def archive(es):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as t:
            for name, kind, payload, mode, link in es:
                x = tarfile.TarInfo(name)
                x.type = kind
                x.mode = mode
                x.linkname = link
                x.size = len(payload) if kind == tarfile.REGTYPE else 0
                t.addfile(x, io.BytesIO(payload) if kind == tarfile.REGTYPE else None)
        return lzma.compress(stream.getvalue(), format=lzma.FORMAT_XZ)

    def index(raw_archive):
        return {"schema": "heptakernel.cas32-local-qualified-attempt-archive.v1",
                "source": "synthetic-data-only", "files": copy.deepcopy(files),
                "directories": copy.deepcopy(dirs), "archive": r.identity(raw_archive)}

    def save_case(name, raw_archive, idx):
        (a.output / (name + ".tar.xz")).write_bytes(raw_archive)
        (a.output / (name + ".index.json")).write_text(
            json.dumps(idx, sort_keys=True, indent=2) + "\n")

    base = archive(entries)
    idx = index(base)
    save_case("valid", base, idx)
    assert r.inspect_archive(base, idx) == {"owned/data": data}
    results.append({"name": "valid", "status": "ACCEPTED_PASS", "kind": "archive"})

    def reject(name, operation, kind):
        try:
            operation()
        except r.RestoreError as e:
            results.append({"name": name, "status": "REJECTED_PASS", "kind": kind,
                            "exception_type": type(e).__name__, "message": str(e)})
        else:
            raise AssertionError("accepted malformed data: " + name)

    variants = {
        "traversal": [entries[0], ("../escape", tarfile.REGTYPE, data, 0o400, "")],
        "absolute": [entries[0], ("/escape", tarfile.REGTYPE, data, 0o400, "")],
        "dot-component": [entries[0], ("owned/./data", tarfile.REGTYPE, data, 0o400, "")],
        "symlink": [entries[0], ("owned/data", tarfile.SYMTYPE, b"", 0o400, "../escape")],
        "hardlink": [entries[0], ("owned/data", tarfile.LNKTYPE, b"", 0o400, "owned")],
        "fifo": [entries[0], ("owned/data", tarfile.FIFOTYPE, b"", 0o400, "")],
        "duplicate-file": entries + [entries[1]],
        "duplicate-directory": entries + [entries[0]],
        "extra-file": entries + [("owned/extra", tarfile.REGTYPE, b"x", 0o400, "")],
        "missing-file": [entries[0]],
        "wrong-file-mode": [entries[0], ("owned/data", tarfile.REGTYPE, data, 0o600, "")],
        "wrong-directory-mode": [("owned", tarfile.DIRTYPE, b"", 0o700, ""), entries[1]],
        "changed-bytes-same-length": [entries[0], ("owned/data", tarfile.REGTYPE,
                                                    b"X" + data[1:], 0o400, "")],
    }
    for name, es in variants.items():
        compressed = archive(es)
        current_index = index(compressed)
        save_case(name, compressed, current_index)
        reject(name, lambda c=compressed, i=current_index: r.inspect_archive(c, i), "archive")

    indices = {}
    q = index(base)
    q["directories"] = {}
    indices["unlisted-parent"] = q
    q = index(base)
    q["directories"]["owned/data"] = 0o500
    indices["file-directory-conflict"] = q
    q = index(base)
    q["files"]["owned/data"]["bytes"] = True
    indices["boolean-size"] = q
    q = index(base)
    q["files"]["owned/data"]["mode"] = 0o4400
    indices["privileged-file-mode"] = q
    for name, current_index in indices.items():
        save_case(name, base, current_index)
        reject(name, lambda i=current_index: r.inspect_archive(base, i), "index")
    duplicate_json = b'{"schema":1,"schema":2}'
    (a.output / "duplicate-key.json").write_bytes(duplicate_json)
    reject("duplicate-json-key", lambda: r.json_data(duplicate_json), "json")
    reject("wrong-release-archive", lambda: r.pin(base, r.ARCHIVE_BYTES,
           r.ARCHIVE_SHA256, "archive"), "release-pin")

    operations = [
        ("popen-patched", lambda: r.subprocess.Popen(["/nonexistent-cas32-subject"]), "patched-function"),
        ("memfd-patched", lambda: r.os.memfd_create("cas32-forbidden"), "patched-function"),
        ("ctypes-audit", lambda: sys.audit("ctypes.dlopen", "not-a-library"), "synthetic-audit-event"),
        ("mmap-audit", lambda: sys.audit("mmap.__new__", -1, 4096, 0, 0), "synthetic-audit-event"),
        ("read-only-write", lambda: (a.output / "forbidden-write").write_bytes(b"x"), "blocked-file-open"),
    ]
    for name, operation, method in operations:
        with r.data_only(read_only=True) as guard:
            try:
                operation()
            except r.ExecutionForbidden as e:
                message = str(e)
            else:
                raise AssertionError("operation guard did not reject: " + name)
        assert len(guard["blocked_events"]) == 1
        assert not (a.output / "forbidden-write").exists()
        results.append({"name": name, "status": "REJECTED_PASS", "kind": "execution-guard",
                        "method": method, "message": message,
                        "blocked_events": guard["blocked_events"]})
    assert len(results) == 25
    report = {
        "schema": "heptakernel.cas32-data-restore-synthetic-controls.v1",
        "status": "PASS",
        "restorer": dict(r.identity(raw), path=str(a.restorer)),
        "accepted_archive_cases": 1,
        "malformed_data_rejected": 19,
        "guard_rejections": 5,
        "new_subprocesses": 0, "new_compiler_invocations": 0,
        "new_native_subject_invocations": 0, "new_library_loads": 0,
        "new_memfds": 0, "guest_executions": 0,
        "synthetic_data_only": True,
        "ctypes_and_mmap_cases_use_synthetic_audit_events": True,
        "results": results,
    }
    raw_report = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    (a.output / "report.json").write_bytes(raw_report)
    print(json.dumps({"status": "PASS", "accepted": 1, "malformed_rejections": 19,
                      "guard_rejections": 5, "new_native_subject_invocations": 0,
                      "report": dict(r.identity(raw_report), path=str(a.output / "report.json"))},
                     sort_keys=True))

if __name__ == "__main__":
    main()

