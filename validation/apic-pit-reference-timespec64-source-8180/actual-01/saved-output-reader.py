# SPDX-License-Identifier: MIT
"""Read complete saved PIT data files after the unique original invocation."""
import hashlib
import json
import os
from pathlib import Path
import stat

ROOT = Path("/tmp/heptakernel-8180-pit-timespec-static-r-01")
PRIOR = Path("/tmp/heptakernel-8180-pit-timespec-preparation-r-01/final-preparation.json")
SELF = Path("/tmp/heptakernel-8180-pit-timespec-preparation-r-01/saved-output-reader.py")

def need(condition, reason):
    if not condition:
        raise ValueError(reason)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def stable(st):
    return {"device": st.st_dev, "inode": st.st_ino, "bytes": st.st_size,
            "mode": st.st_mode, "links": st.st_nlink,
            "mtime_ns": str(st.st_mtime_ns), "ctime_ns": str(st.st_ctime_ns)}

def read_whole(path, limit=2097152, required_mode=None):
    path = Path(path)
    need(path.is_absolute(), "absolute path")
    for parent in reversed(path.parents):
        st = parent.lstat()
        need(stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode), "ordinary parent")
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode), "regular file")
    need(st.st_nlink == 1 and 0 <= st.st_size <= limit, "bounded unique file")
    if required_mode is not None:
        need(stat.S_IMODE(st.st_mode) == required_mode, "required copy mode")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        need(stable(os.fstat(fd)) == stable(st), "opened same file")
        with os.fdopen(fd, "rb", closefd=False) as handle:
            raw = handle.read(limit + 1)
        need(len(raw) == st.st_size, "whole read")
        need(stable(os.fstat(fd)) == stable(st), "stable descriptor")
        need(stable(path.lstat()) == stable(st), "stable path")
    finally:
        os.close(fd)
    return raw, {"path": str(path), **identity(raw), "stat": stable(st)}

def main():
    own, own_receipt = read_whole(SELF, 20000)
    prior_raw, prior_receipt = read_whole(PRIOR)
    need(identity(prior_raw) == {"bytes": 19860,
         "sha256": "becfba4a5d153e55eca5efbceafd821b71884813619b1865069b056cf273b05f",
         "git_blob": "b0d375731c9fa30b28afc82e43e110ad8db023f7"}, "fixed prior preparation")
    prior = json.loads(prior_raw)
    need(prior["files"] == 17 and prior["bytes"] == 231453, "prior count")
    data = ROOT / "data-01"
    dst = data.lstat()
    need(stat.S_ISDIR(dst.st_mode) and not stat.S_ISLNK(dst.st_mode), "ordinary result directory")
    names = sorted(p.name for p in data.iterdir())
    need(len(names) <= 2 and set(names) <= {"pit-timespec64-static.json", "failure.json"}, "bounded saved outputs")
    saved = []
    for rel in tuple("data-01/" + name for name in names) + ("static.stdout", "static.stderr"):
        raw, receipt = read_whole(ROOT / rel, required_mode=0o600 if rel.startswith("data-01/") else None)
        saved.append({"relative_path": rel, **receipt, "complete_text": raw.decode("utf-8")})
    current = []
    for row in prior["all_seventeen_before_after"]:
        raw, receipt = read_whole(ROOT / row["relative_path"], required_mode=0o600)
        need(identity(raw) == row["identity"], "unchanged whole input")
        need(receipt["stat"] == row["after_syntax"] == row["prepared_before"], "unchanged input stat")
        current.append({"role": row["role"], "relative_path": row["relative_path"], **receipt})
    for item in current:
        raw, receipt = read_whole(item["path"], required_mode=0o600)
        need(receipt == {k: v for k, v in item.items() if k not in ("role", "relative_path")}, "all seventeen final reread")
    for item in saved:
        raw, receipt = read_whole(item["path"], required_mode=0o600 if item["relative_path"].startswith("data-01/") else None)
        need(receipt == {k: v for k, v in item.items() if k not in ("relative_path", "complete_text")}, "saved outputs final reread")
        need(raw.decode("utf-8") == item["complete_text"], "complete saved text preserved")
    need(read_whole(SELF, 20000)[0] == own and read_whole(PRIOR)[0] == prior_raw, "reader and prior unchanged")
    output = {
        "schema": "heptakernel.pit-timespec64-original-output-capture.v1",
        "status": "COMPLETE_SAVED_OUTPUTS_AND_INPUT_POSTREADS_CAPTURED",
        "reader": own_receipt, "prior_preparation": prior_receipt,
        "data_directory": str(data), "data_directory_entries": names,
        "failure_marker_present": "failure.json" in names,
        "complete_files": saved, "all_seventeen_whole_input_postreads": current,
        "author_observer_calls_in_this_capture": 0, "old_method_calls": 0,
        "HIA_compiler_device_target_guest_calls": 0
    }
    print(json.dumps(output, indent=2) + "\n", end="")

if __name__ == "__main__":
    main()
