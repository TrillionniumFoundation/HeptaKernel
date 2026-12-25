import gzip
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

if len(sys.argv) != 2:
    raise ValueError("exact private source-base argument required")
BASE = Path(sys.argv[1])
OUT = BASE / "source-raw-gzip-archive-r1"
PIN_TEXT = sys.stdin.read(65537)
if (len(PIN_TEXT.encode("utf-8")) > 65536 or
        hashlib.sha256(PIN_TEXT.encode("utf-8")).hexdigest() != "2d2643b21d0ed512f60fadf0b07c2057fa3b3022a55d38831d090b179cb37fcb"):
    raise ValueError("exact private six-stream metadata required")
PINS = json.loads(PIN_TEXT)

def require(ok, message):
    if not ok:
        raise ValueError(message)

def no_execution(event, args):
    if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                  "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
            event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
        raise PermissionError("archive-only rejects " + event)
    if event in ("os.remove", "os.rmdir", "os.rename", "os.mkdir", "os.chmod",
                 "os.link", "os.symlink", "os.truncate"):
        values = args[:2] if event in ("os.rename", "os.link", "os.symlink") else args[:1]
        for value in values:
            if isinstance(value, (str, bytes, os.PathLike)):
                path = Path(os.fsdecode(value)).resolve()
                require(path == OUT or OUT in path.parents, "mutation outside fresh archive")

def info(path):
    st = path.lstat()
    require(path.is_absolute() and path.resolve() == path and stat.S_ISREG(st.st_mode)
            and st.st_nlink == 1, "single-link canonical regular file")
    return {"bytes": st.st_size, "mode": stat.S_IMODE(st.st_mode),
            "version": ":".join(str(v) for v in
                               (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))}

def digest_stream(stream, sink=None):
    digest = hashlib.sha256()
    size = rows = 0
    last = b""
    while True:
        part = stream.read(1024 * 1024)
        if not part:
            break
        digest.update(part)
        size += len(part)
        rows += part.count(b"\n")
        last = part[-1:]
        if sink is not None:
            sink.write(part)
    return {"bytes": size, "sha256": digest.hexdigest(),
            "newline_count": rows, "ends_with_newline": last == b"\n"}

require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
        "required -I -S -B")
require(BASE.is_absolute() and BASE.resolve() == BASE and BASE.is_dir(), "fixed canonical base")
require(hashlib.sha256(str(BASE).encode()).hexdigest() == "3517bc2aaf6b4d0aa16610991e8db1ea7ddd848075d0eec7bc4e5a07b97e2bc0",
        "exact frozen private source-base identity")
require(not OUT.exists(), "fresh archive output required")
sys.addaudithook(no_execution)
OUT.mkdir(mode=0o700)
started = time.monotonic()
results = []
for pin in PINS:
    source = BASE / "source-controls-r1" / "suite" / pin["name"]
    before = info(source)
    require(all(before[key] == pin[key] for key in ("bytes", "mode", "version")),
            "original input metadata mismatch")
    target = OUT / (pin["name"] + ".gz")
    with source.open("rb") as inp, target.open("xb") as raw:
        os.fchmod(raw.fileno(), 0o600)
        with gzip.GzipFile(filename="", mode="wb", compresslevel=6,
                           fileobj=raw, mtime=0) as sink:
            observed = digest_stream(inp, sink)
    require(observed["bytes"] == pin["bytes"] and observed["sha256"] == pin["sha256"]
            and observed["ends_with_newline"] and observed["newline_count"] == pin["rows"],
            "original full bytes and exact original line count mismatch")
    require(info(source) == before, "original changed while archiving")
    archive_before = info(target)
    with target.open("rb") as inp:
        compressed_before = digest_stream(inp)
    require(info(target) == archive_before
            and compressed_before["bytes"] == archive_before["bytes"],
            "complete stable compressed identity before decompression")
    with gzip.open(target, "rb") as replay:
        recovered = digest_stream(replay)
    require(recovered == observed, "complete lossless decompression mismatch")
    require(info(target) == archive_before, "archive metadata unchanged after decompression")
    with target.open("rb") as inp:
        archived = digest_stream(inp)
    require(info(target) == archive_before and archived == compressed_before,
            "same complete compressed bytes before and after decompression")
    require(info(source) == before, "original changed during saved archive verification")
    results.append({"source": str(source), "original_identity": pin, "source_before": before,
                    "source_after": info(source), "observed_complete_original": observed,
                    "decompressed_complete_original": recovered, "archive": str(target),
                    "archive_identity": {**archive_before, "sha256": archived["sha256"]},
                    "gzip": {"format": "gzip", "check": "CRC32_AND_ISIZE", "compresslevel": 6,
                             "mtime": 0, "filename": ""}})
report = {"schema": "heptakernel.bitmap-weight-andnot-SOURCE-original-jsonl-lossless-gzip-archive.v1",
          "status": "LOSSLESS_ARCHIVE_PASS", "scope": "Archive existing raw bytes only",
          "original_source_report_sha256": "f34c522e56919f4a5827a2bc6f22cc036bd7d7f2de2e13b2f1bdfe7736a3e9a4",
          "files": results, "original_total_bytes": sum(p["bytes"] for p in PINS),
          "archive_total_bytes": sum(r["archive_identity"]["bytes"] for r in results),
          "elapsed_seconds": time.monotonic() - started,
          "project_imports": 0, "project_tests": 0, "compiler": 0, "decoder": 0,
          "library_loads": 0, "subject_calls": 0, "guest": 0}
raw_report = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("utf-8")
path = OUT / "report.json"
with path.open("xb") as stream:
    os.fchmod(stream.fileno(), 0o600)
    stream.write(raw_report)
require(path.read_bytes() == raw_report, "report complete byte readback")
print(json.dumps({"status": report["status"], "original_total_bytes": report["original_total_bytes"],
                  "archive_total_bytes": report["archive_total_bytes"],
                  "report": str(path), "report_sha256": hashlib.sha256(raw_report).hexdigest()},
                 sort_keys=True))
