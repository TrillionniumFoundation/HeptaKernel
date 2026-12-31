import argparse, hashlib, json, os, stat
from pathlib import Path

def require(condition, message):
    if not condition:
        raise ValueError(message)

def digest(data):
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}

def file_bytes(path):
    p = Path(path)
    require(p.is_absolute() and str(p.resolve()) == str(p), "Noncanonical path")
    require(not any(x == ".git" or x.startswith(".hepta-") for x in p.parts), "Excluded path")
    for parent in p.parents:
        require(not stat.S_ISLNK(parent.lstat().st_mode), "Symlink parent")
    fd = os.open(str(p), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode), "Not a regular file")
        chunks = []
        while True:
            chunk = os.read(fd, 1048576)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(fd)
        require((before.st_dev, before.st_ino, before.st_size, before.st_mode, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mode, after.st_mtime_ns, after.st_ctime_ns),
                "File changed while read")
        data = b"".join(chunks)
        require(len(data) == before.st_size, "Incomplete read")
        return data, {"path": str(p), **digest(data), "mode": stat.S_IMODE(before.st_mode)}
    finally:
        os.close(fd)

def check_identity(row):
    _, actual = file_bytes(row["path"])
    require(all(type(row[k]) is type(actual[k]) and row[k] == actual[k]
                for k in ("path", "bytes", "sha256", "git_blob", "mode")), "Identity mismatch: " + row["path"])
    return actual

parser = argparse.ArgumentParser()
parser.add_argument("--spec", required=True)
parser.add_argument("--spec-sha256", required=True)
parser.add_argument("--author-sha256", required=True)
parser.add_argument("--output", required=True)
args = parser.parse_args()
raw, spec_id = file_bytes(args.spec)
_, author_id = file_bytes(str(Path(__file__).absolute()))
require(spec_id["sha256"] == args.spec_sha256, "Spec binding changed")
require(author_id["sha256"] == args.author_sha256, "Author binding changed")
seal = json.loads(raw)
require(set(seal) == {"schema", "campaign_root", "input_manifest", "preflight_report", "terminal_reports", "extra_files"},
        "Wrong seal shape")
require(seal["schema"] == "heptakernel.itimerspec64-valid-native-preservation-inputs.v1", "Wrong seal schema")
require(len(seal["terminal_reports"]) == 7, "Wrong terminal count")
for row in [seal["input_manifest"], seal["preflight_report"], *seal["terminal_reports"], *seal["extra_files"]]:
    check_identity(row)
for name, identity in (("seal-spec.json", spec_id), ("build-seal.py", author_id)):
    seal["extra_files"].append({"kind": "source-history", "archive_path": "preparation/seal-author/" + name, **identity})
seal["extra_files"].sort(key=lambda row: row["archive_path"])
require(len({r["archive_path"] for r in seal["extra_files"]}) == len(seal["extra_files"]), "Duplicate archive path")
require(len({r["path"] for r in seal["extra_files"]}) == len(seal["extra_files"]), "Duplicate source path")
out = Path(args.output)
require(str(out.parent.resolve()) == str(out.parent), "Noncanonical output parent")
require(str(out.parent) == seal["campaign_root"] + "/preservation", "Unexpected output location")
data = (json.dumps(seal, indent=2, sort_keys=True) + "\n").encode("utf-8")
fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
try:
    with os.fdopen(fd, "wb", closefd=False) as stream:
        stream.write(data); stream.flush(); os.fsync(fd)
finally:
    os.close(fd)
_, identity = file_bytes(str(out))
require(identity["mode"] == 0o600 and identity["sha256"] == hashlib.sha256(data).hexdigest(), "Saved seal differs")
print(json.dumps({"status": "SEALED", "extra_files": len(seal["extra_files"]),
                  "terminal_reports": len(seal["terminal_reports"]), "seal": identity}, sort_keys=True))
