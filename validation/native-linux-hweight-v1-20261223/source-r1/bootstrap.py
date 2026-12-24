import hashlib
import json
from pathlib import Path
import stat
import sys

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-hweight-v1-source-r1")
EXPECTED = json.loads(r'''{
  "drivers-whole-inverse.json": {
    "bytes": 78741,
    "sha256": "b4f59c16d14374d669dd3b18b9e3d38ea7640ba2263ac7256e9775712ba16613",
    "git_blob": "a2c9792c3e7770627fa3956b39ad8c51de5c7a89",
    "mode": 420
  },
  "parent-prepare.py": {
    "bytes": 34596,
    "sha256": "e83bfde27327c0f0f036052bb3395128e2c2ece92c1ad1f41716ec79a5a36c4b",
    "git_blob": "09d2f5361bff522a3f6933b10a6b559aa4b56818",
    "mode": 420
  },
  "parent-source-audit.py": {
    "bytes": 19762,
    "sha256": "40d2ea5401fb05cc2d87bb5168481e8c9d53c39dd8ebd5a17c0c56b161dfa9a7",
    "git_blob": "d7c1b9eb3386c1f2c17d987194026d716f1ae002",
    "mode": 420
  },
  "prepare.py": {
    "bytes": 32427,
    "sha256": "0e42f8f3e3190ccd9769f996299a79f2dd0fd24148ab4021b5f1ec395e0f3960",
    "git_blob": "6cecfb5216f6e387d772f280a338f7871f417749",
    "mode": 420
  },
  "selection.json": {
    "bytes": 70764,
    "sha256": "04ded96298b3bd94118b7a247a31b5b173e9333fb534bfc5c0821c7aefbe15e5",
    "git_blob": "b900fdc99b1b63905cc5626f28d8cacfdc2732c1",
    "mode": 420
  },
  "source-audit.py": {
    "bytes": 19757,
    "sha256": "df67d06cf466d95c96683772e2d63668821760b1d6bda070cc0455a8423f8fce",
    "git_blob": "5ee2e284fd4b31f0c849c55fe378fd2936c83402",
    "mode": 420
  },
  "source-bundle.json": {
    "bytes": 312876,
    "sha256": "7b294fedde4b09f919e3899a822bbad76bf3220ba3f23a63bf0f3e7bcb2a2761",
    "git_blob": "7c94526bd388f382b1f17ed681b6876d38e4b196",
    "mode": 420
  }
}''')

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw, mode):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
            "mode": mode}

def no_machine(event, args):
    if (event in ("subprocess.Popen", "os.system", "os.fork", "os.forkpty",
                  "os.posix_spawn", "os.posix_spawnp", "pty.spawn") or
            event.startswith(("os.exec", "os.spawn", "ctypes.", "socket."))):
        raise PermissionError("pure preparation rejects " + event)

def stable(path):
    first = path.lstat()
    require(path.is_absolute() and path.resolve() == path and
            stat.S_ISREG(first.st_mode) and first.st_nlink == 1, "canonical single-link regular file")
    raw = path.read_bytes()
    last = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(all(getattr(first, field) == getattr(last, field) for field in fields),
            "file changed during complete read")
    return raw, identity(raw, stat.S_IMODE(first.st_mode))

require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode, "required -I -S -B")
sys.addaudithook(no_machine)
stdin_raw = sys.stdin.buffer.read((1 << 20) + 1)
require(0 < len(stdin_raw) <= 1 << 20, "bounded exact stdin")
payload = json.loads(stdin_raw)
require(payload["schema"] == "heptakernel.linux-hweight-v1-preparation-bootstrap-input.v1",
        "exact bootstrap schema")
require(payload["base"] == str(BASE), "fixed fresh base")
supplied = {row["name"]: row for row in payload["files"]}
require(len(supplied) == len(payload["files"]) == len(EXPECTED) and set(supplied) == set(EXPECTED),
        "all and only reviewed preparation files")
raw_files = {}
for name, pin in EXPECTED.items():
    require(Path(name).name == name and name not in ("", ".", ".."), "review basename")
    row = supplied[name]
    raw = row["content"].encode("utf-8")
    require({key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")} ==
            identity(raw, pin["mode"]) == pin, "whole reviewed input bytes/mode")
    raw_files[name] = raw
require(BASE.is_absolute() and BASE.resolve() == BASE and BASE.parent.is_dir() and not BASE.exists(),
        "new canonical task base only")
BASE.mkdir(mode=0o700)
review = BASE / "review-r1"
review.mkdir(mode=0o700)
for name, raw in raw_files.items():
    path = review / name
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(EXPECTED[name]["mode"])
    require(stable(path)[1] == EXPECTED[name], "new review file full readback")
before = {name: stable(review / name)[1] for name in EXPECTED}
require(before == EXPECTED, "exact seven review inputs before preparation")
prepare = review / "prepare.py"
sys.argv = [str(prepare), "--selection", str(review / "selection.json"),
            "--bundle", str(review / "source-bundle.json"),
            "--source-audit", str(review / "source-audit.py"),
            "--output", str(BASE / "preparation-r1")]
exit_code = None
try:
    exec(compile(raw_files["prepare.py"], str(prepare), "exec"),
         {"__name__": "__main__", "__file__": str(prepare), "__builtins__": __builtins__})
    exit_code = 0
except SystemExit as error:
    exit_code = 0 if error.code is None else error.code
    if exit_code != 0:
        raise
finally:
    after = {name: stable(review / name)[1] for name in EXPECTED}
    receipt = {"schema": "heptakernel.linux-hweight-v1-preparation-bootstrap-receipt.v1",
               "stdin": {k: v for k, v in identity(stdin_raw, 0o644).items() if k != "mode"},
               "review_before": before, "review_after": after,
               "unchanged": before == after == EXPECTED, "preparation_exit": exit_code,
               "project_functions_executed": 0, "compiler": 0, "decoder": 0,
               "gate": 0, "subject_load": 0, "subject_call": 0, "guest": 0}
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    path = BASE / "bootstrap-receipt.json"
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o644)
    require(stable(path)[1] == identity(raw, 0o644), "bootstrap receipt full readback")
    require(before == after == EXPECTED, "complete review files unchanged")
