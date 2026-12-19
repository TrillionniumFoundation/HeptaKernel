# SPDX-License-Identifier: MIT
"""One new read-only current preflight; no project import or checker call."""
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

ROOT = Path("/tmp/heptakernel-8180-pit-timespec-static-r-01")
PRIOR = Path("/tmp/heptakernel-8180-pit-timespec-preparation-r-01/final-preparation.json")
PRIOR_SHA = "becfba4a5d153e55eca5efbceafd821b71884813619b1865069b056cf273b05f"
PRIOR_GIT = "b0d375731c9fa30b28afc82e43e110ad8db023f7"
GATE_GIT = "ab006458c1a30d99ba5eb466ee5fd1973dfe5ece"

def need(value, message):
    if not value:
        raise ValueError(message)

def stable(s):
    return {"device": s.st_dev, "inode": s.st_ino, "bytes": s.st_size,
            "mode": s.st_mode, "links": s.st_nlink,
            "mtime_ns": str(s.st_mtime_ns), "ctime_ns": str(s.st_ctime_ns)}

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def full(path, cap, input_file=False):
    for p in [path.parent, *path.parent.parents]:
        need(stat.S_ISDIR(p.lstat().st_mode) and not p.is_symlink(), "parent chain")
    s0 = path.lstat()
    need(stat.S_ISREG(s0.st_mode) and s0.st_nlink == 1, "regular exclusive file")
    if input_file:
        need(stat.S_IMODE(s0.st_mode) == 0o600, "input mode")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        need(stable(os.fstat(fd)) == stable(s0), "descriptor before")
        parts = []
        size = 0
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            size += len(part)
            need(size <= cap, "file cap")
            parts.append(part)
        need(stable(os.fstat(fd)) == stable(s0), "descriptor after")
    finally:
        os.close(fd)
    need(stable(path.lstat()) == stable(s0), "path after")
    body = b"".join(parts)
    need(len(body) == s0.st_size, "whole length")
    return body, stable(s0)

def strict_pairs(pairs):
    result = {}
    for k, v in pairs:
        need(k not in result, "duplicate key")
        result[k] = v
    return result

def main():
    need(sys.implementation.name == "cpython" and sys.platform == "linux", "runtime")
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and not sys.flags.optimize, "flags")
    need(len(sys.argv) == 2 and len(sys.argv[1]) == 64, "self pin argument")
    own_before, own_stat = full(Path(__file__), 65536)
    need(identity(own_before)["sha256"] == sys.argv[1], "whole self pin")
    prior_raw, prior_stat = full(PRIOR, 65536, True)
    need(identity(prior_raw) == {"bytes": 19860, "sha256": PRIOR_SHA, "git_blob": PRIOR_GIT}, "prior receipt")
    prior = json.loads(prior_raw, object_pairs_hook=strict_pairs)
    need(prior["status"] == "SEVENTEEN_COMPLETE_INPUTS_AND_SYNTAX_ONLY_VERIFIED", "prior status")
    need(prior["files"] == 17 and prior["bytes"] == 231453 and prior["checker_calls"] == 0 and prior["syntax_calls"] == 1, "prior counts")
    inputs = []
    paths = set()
    roles = set()
    for row in prior["all_seventeen_before_after"]:
        rel = Path(row["relative_path"])
        need(not rel.is_absolute() and ".." not in rel.parts and rel.parent in (Path("."), Path("inputs")), "relative path")
        need(str(rel) not in paths and row["role"] not in roles, "unique role/path")
        paths.add(str(rel))
        roles.add(row["role"])
        body, now = full(ROOT / rel, 2097152, True)
        need(identity(body) == row["identity"], "current whole input")
        need(now == row["prepared_before"] == row["after_syntax"], "current stable input metadata")
        inputs.append({"role": row["role"], "path": str(ROOT / rel), **identity(body), "stat": now, "same_as_saved_preparation": True})
    need(len(inputs) == 17 and sum(x["bytes"] for x in inputs) == 231453, "current input counts")
    need({str(p.relative_to(ROOT)) for p in ROOT.rglob("*") if p.is_file()} == paths, "exact input inventory")
    need(not any(p.is_symlink() for p in ROOT.rglob("*")), "no root symlinks")
    runtimes = []
    for row in prior["runtime_before_after"]:
        old = row["after"]
        path = Path(old["path"])
        need(os.path.realpath(path) == old["realpath"], "runtime resolution")
        resolved = Path(old["realpath"])
        s0 = resolved.stat()
        need(stat.S_ISREG(s0.st_mode), "runtime file")
        digest = hashlib.sha256()
        total = 0
        with resolved.open("rb") as f:
            need(stable(os.fstat(f.fileno())) == stable(s0), "runtime descriptor before")
            while True:
                part = f.read(1048576)
                if not part:
                    break
                total += len(part)
                need(total <= 268435456, "runtime cap")
                digest.update(part)
            need(stable(os.fstat(f.fileno())) == stable(s0), "runtime descriptor after")
        need(stable(resolved.stat()) == stable(s0) and os.path.realpath(path) == old["realpath"], "runtime path after")
        now = {"path": str(path), "realpath": str(resolved), "bytes": total,
               "sha256": digest.hexdigest(), "mode": s0.st_mode,
               "device": s0.st_dev, "inode": s0.st_ino,
               "mtime_ns": str(s0.st_mtime_ns), "ctime_ns": str(s0.st_ctime_ns)}
        need(now == old == row["before"], "current exact runtime identity and stat")
        runtimes.append(now)
    need(len(runtimes) == 4, "runtime count")
    fresh = [ROOT / "data-01", ROOT / "static.stdout", ROOT / "static.stderr"]
    need(all(not os.path.lexists(p) for p in fresh), "fresh actual paths")
    own_after, own_after_stat = full(Path(__file__), 65536)
    prior_after, prior_after_stat = full(PRIOR, 65536, True)
    need(own_after == own_before and own_after_stat == own_stat, "self postread")
    need(prior_after == prior_raw and prior_after_stat == prior_stat, "saved receipt postread")
    result = {"schema": "heptakernel.pit-timespec64-current-first-preflight.v1",
              "status": "CURRENT_SEVENTEEN_INPUTS_FOUR_RUNTIMES_AND_FRESH_PATHS_VERIFIED",
              "root_gate": GATE_GIT, "method": identity(own_before), "method_stat": own_stat,
              "saved_preparation": identity(prior_raw), "saved_preparation_stat": prior_stat,
              "inputs": inputs, "input_files": 17, "input_bytes": 231453,
              "runtimes": runtimes, "fresh_absent": [str(p) for p in fresh],
              "reader_calls": 1, "checker_calls": 0,
              "old_method_HIA_compiler_device_target_guest_calls": 0}
    encoded = json.dumps(result, indent=2) + "\n"
    need(len(encoded.encode("utf-8")) <= 131072, "receipt cap")
    sys.stdout.write(encoded)

if __name__ == "__main__":
    main()
