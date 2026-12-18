#!/usr/bin/env python3
"""Preserve the exact completed profile4 output as data; no compiler or object entry."""
import gzip, hashlib, io, json, os, stat, sys, tarfile, zlib
from pathlib import Path

TASK = Path("/var/tmp/heptakernel-8180-profiles4-stack-01")
SOURCE = Path("/var/tmp/heptakernel-8180-profiles4-stack-recovery-01.py")
OUT = Path("/var/tmp/heptakernel-8180-profiles4-stack-recovery-01")
REPORT = {"bytes":81094,"sha256":"3321082b6cdc09dd7724457d344bf212ae569950d7299fc0214ec9f19dbf93d4","git_blob":"11155d506a1e53f6e93c6875960ad49f43f99774"}
MAX_ALL = 128 * 1024 * 1024
MAX_FILE = 64 * 1024 * 1024
MAX_GZIP = 8 * 1024 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(data):
    return {"bytes":len(data),"sha256":hashlib.sha256(data).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()}

def read(path):
    need(path.is_absolute() and path.resolve(strict=True) == path, "exact canonical input path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_FILE, "regular bounded input")
    data = path.read_bytes()
    after = path.lstat()
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) ==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns),
         "stable complete input")
    return data, {**identity(data),"mode":stat.S_IMODE(after.st_mode)}

class LimitedWriter:
    def __init__(self, stream):
        self.stream, self.used = stream, 0
    def write(self, data):
        need(self.used + len(data) <= MAX_GZIP, "bounded archive write")
        count = self.stream.write(data)
        need(count == len(data), "complete archive write")
        self.used += count
        return count
    def flush(self):
        return self.stream.flush()
    def tell(self):
        return self.stream.tell()

def main():
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode
         and not sys.flags.optimize, "isolated unoptimized data reader")
    need(os.geteuid() == 1000 and Path(__file__).resolve(strict=True) == SOURCE,
         "fixed unprivileged recovery source")
    own, own_id = read(SOURCE)
    need(own_id["git_blob"] == os.environ["HEPTAKERNEL_RECOVERY_SOURCE_GIT_BLOB"],
         "frozen recovery source")
    report_raw, report_id = read(TASK / "output/report.json")
    need(identity(report_raw) == REPORT, "complete original report")
    report = json.loads(report_raw)
    need(report["status"] == "FOUR_ORIGINAL_PROFILE_DOUBLE_COMPILE_CANONICAL_OBJECT_PASS"
         and report["actual_HIA_compiler_calls"] == 8
         and report["actual_native_entries"] == 0 and report["actual_Analyzer_calls"] == 0,
         "actual fixed completed campaign")
    need(len(report["commands"]) == 8 and all(x["started"] is True
         and x["exit_code"] == 0 and x["timeout_seconds"] == 120
         and x["stderr"]["bytes"] == 0 for x in report["commands"]),
         "eight original completed compiler calls")
    wanted = dict(report["artifacts_before_report"])
    wanted["report.json"] = {**REPORT,"mode":0o600}
    need(len(wanted) == 35 and len(report["inputs"]) == 94, "complete original file counts")
    actual = set()
    for path in (TASK / "output").rglob("*"):
        need(not path.is_symlink(), "no output symlink")
        if not path.is_dir():
            actual.add(str(path.relative_to(TASK / "output")))
    need(actual == set(wanted), "exact complete output path set")
    output_data, outputs = {}, {}
    for name, expected in wanted.items():
        need(name and not name.startswith("/") and ".." not in name.split("/"),
             "safe original relative path")
        data, row = read(TASK / "output" / name)
        need(row == expected, "complete original output identity and mode: "+name)
        output_data[name], outputs[name] = data, row
    inputs = {}
    for name, expected in report["inputs"].items():
        _, row = read(Path(name))
        need(row == expected, "unchanged original input: "+name)
        inputs[name] = row
    original_bytes = sum(x["bytes"] for x in inputs.values()) + sum(x["bytes"] for x in outputs.values())
    need(original_bytes == 30355723 and original_bytes + len(own) + MAX_GZIP + 1024*1024 <= MAX_ALL,
         "whole original accounting plus bounded recovery output")
    need(not OUT.exists(), "new data recovery directory")
    os.umask(0o077)
    OUT.mkdir(mode=0o700)
    archive = OUT / "original-output.tar.gz"
    with archive.open("xb") as file:
        with gzip.GzipFile(filename="", mode="wb", fileobj=LimitedWriter(file), mtime=0, compresslevel=6) as gz:
            with tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                for name in sorted(output_data):
                    info = tarfile.TarInfo("output/" + name)
                    info.size = len(output_data[name])
                    info.mode = outputs[name]["mode"]
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    info.mtime = 0
                    tar.addfile(info, io.BytesIO(output_data[name]))
        file.flush()
        os.fsync(file.fileno())
    archive.chmod(0o600)
    packed, packed_id = read(archive)
    need(len(packed) <= MAX_GZIP, "bounded full gzip")
    with gzip.GzipFile(fileobj=io.BytesIO(packed), mode="rb") as gz:
        expanded = gz.read(MAX_GZIP + 1)
        need(len(expanded) <= MAX_GZIP and gz.read(1) == b"", "bounded full USTAR")
    checked = {}
    with tarfile.open(fileobj=io.BytesIO(expanded), mode="r:") as tar:
        for member in tar.getmembers():
            need(member.isfile() and member.name.startswith("output/")
                 and member.name not in checked, "ordinary unique original member")
            name = member.name[7:]
            need(name in wanted, "known original member")
            data = tar.extractfile(member).read()
            need(data == output_data[name] and member.mode == wanted[name]["mode"],
                 "whole original member readback")
            checked[member.name] = {**identity(data),"mode":member.mode}
    need(len(checked) == 35, "all original members read back")
    for name, expected in inputs.items():
        need(read(Path(name))[1] == expected, "post-archive unchanged original input")
    for name, expected in outputs.items():
        need(read(TASK / "output" / name)[1] == expected, "post-archive unchanged original output")
    need(read(SOURCE)[1] == own_id, "unchanged recovery source")
    receipt = {"schema":"heptakernel.vfs-profile4-complete-output-recovery.v1",
        "status":"COMPLETE_ORIGINAL35_OUTPUT_BYTES_PRESERVED",
        "source":own_id,"original_report":REPORT,"archive":packed_id,
        "python_version":sys.version,"zlib_version":zlib.ZLIB_VERSION,
        "zlib_runtime_version":zlib.ZLIB_RUNTIME_VERSION,
        "archive_path":str(archive),"full_uncompressed_tar":identity(expanded),
        "members":checked,"original_inputs":inputs,"original_output_count":35,
        "original_input_count":94,"original_charged_bytes":original_bytes,
        "original_reported_started_compiler_calls":8,
        "source_scope":"Only original file reads, hashes, TAR/gzip storage and complete re-reads. No object, compiler, original validator, linker, native subject or Analyzer was called.",
        "compiler_calls":0,"native_calls":0,"Analyzer_calls":0,"ref_updates":0}
    raw = (json.dumps(receipt,sort_keys=True,indent=2)+"\n").encode()
    need(len(raw) <= 1024*1024 and original_bytes + len(own) + len(packed) + len(raw) <= MAX_ALL,
         "complete final recovery budget")
    path = OUT / "receipt.json"
    with path.open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())
    path.chmod(0o600)
    need(read(path)[0] == raw, "complete receipt readback")
    print(json.dumps({"status":receipt["status"],"receipt":identity(raw),
                      "archive":identity(packed),"archive_path":str(archive)},sort_keys=True))

if __name__ == "__main__":
    main()
