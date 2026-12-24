import lzma
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-v1-source-r2")
OUT = BASE / "raw-xz-archive-r1"
PINS = [
    {"name": "corpus.jsonl", "bytes": 65738185,
     "sha256": "5a443bcf3ac5c289fc6ec2eb6e9922fde1eb3e3b6f5dc6a5f7af3fe8869f24cf",
     "mode": 384,
     "version": "2050:9989890:65738185:1798080767837751473:1798080767837751473"},
    {"name": "goldens.jsonl", "bytes": 2474328,
     "sha256": "ac34224f8fb71a2f5cc0a6389c605b1df1174666e2a46c1db8dbb8e035a6274c",
     "mode": 384,
     "version": "2050:9989894:2474328:1798080768274737766:1798080768274737766"},
    {"name": "properties.jsonl", "bytes": 32209507,
     "sha256": "79c155b4147d3d088322e8a232c1d273731bf7f3c097bdcbc962e67cfe58c7a2",
     "mode": 384,
     "version": "2050:9989896:32209507:1798080768826720451:1798080768826720451"},
]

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
require(not OUT.exists(), "fresh archive output required")
sys.addaudithook(no_execution)
OUT.mkdir(mode=0o700)
started = time.monotonic()
results = []
for pin in PINS:
    source = BASE / "source-controls-r2" / "suite" / pin["name"]
    before = info(source)
    require(all(before[key] == pin[key] for key in ("bytes", "mode", "version")),
            "original input metadata mismatch")
    target = OUT / (pin["name"] + ".xz")
    with source.open("rb") as inp, target.open("xb") as raw:
        os.fchmod(raw.fileno(), 0o600)
        with lzma.LZMAFile(raw, mode="w", format=lzma.FORMAT_XZ,
                           check=lzma.CHECK_CRC64, preset=6) as sink:
            observed = digest_stream(inp, sink)
    require(observed["bytes"] == pin["bytes"] and observed["sha256"] == pin["sha256"]
            and observed["ends_with_newline"], "original full bytes mismatch")
    require(info(source) == before, "original changed while archiving")
    with lzma.open(target, "rb") as replay:
        recovered = digest_stream(replay)
    require(recovered == observed, "complete lossless decompression mismatch")
    archive_before = info(target)
    with target.open("rb") as inp:
        archived = digest_stream(inp)
    require(info(target) == archive_before, "archive changed during complete readback")
    require(info(source) == before, "original changed during saved archive verification")
    results.append({"source": str(source), "original_identity": pin, "source_before": before,
                    "source_after": info(source), "observed_complete_original": observed,
                    "decompressed_complete_original": recovered, "archive": str(target),
                    "archive_identity": {**archive_before, "sha256": archived["sha256"]},
                    "xz": {"format": "FORMAT_XZ", "check": "CHECK_CRC64", "preset": 6}})
report = {"schema": "heptakernel.kstrto32-source-original-jsonl-lossless-xz-archive.v1",
          "status": "LOSSLESS_ARCHIVE_PASS", "scope": "Archive existing raw bytes only",
          "original_source_report_sha256": "316f06e2669b172a6cb99888498cfdea7492ebd8f8cbcc278dbeadc6b5348705",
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
