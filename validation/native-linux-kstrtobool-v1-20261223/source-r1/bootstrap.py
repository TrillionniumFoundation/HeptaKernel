import hashlib
import json
from pathlib import Path
import stat
import sys

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-kstrtobool-source-r1")
EXPECTED = json.loads(r'''{
  "drivers-whole-inverse.json": {
    "bytes": 41397,
    "git_blob": "57a701c2ec42b0d2cb17685b04b97ba7a7fef191",
    "mode": 420,
    "sha256": "30ae19f96755a2d8c557e910b3f6ee67d8d7a21848252a17c33e6def9b623068"
  },
  "parent-prepare.py": {
    "bytes": 20419,
    "git_blob": "0aef40cf988b4c23c84d95b27e0f0da22315766c",
    "mode": 420,
    "sha256": "3700a902d1eed74b9926c04afab432b7a07ec15a0a9979ae2c042fe4d3b58e92"
  },
  "parent-source-audit.py": {
    "bytes": 18956,
    "git_blob": "e7c653672f2418c60245273347bde0dd1968f0f6",
    "mode": 420,
    "sha256": "909290735a2995b0b2512c9e81868cd5d40ee71711c3d1acb2993741de8adb0a"
  },
  "prepare.py": {
    "bytes": 21361,
    "git_blob": "e5d92576a893493bfaab3bfe620503508bfd4036",
    "mode": 420,
    "sha256": "b72dd5b0d3614860da226612f0d0201f061236982170d393cf262f6afdb5b1ca"
  },
  "selection.json": {
    "bytes": 11361,
    "git_blob": "6d99951b87b41a4cd2882c991e50e4059355bd3d",
    "mode": 420,
    "sha256": "562e5ed14dc90309257c41e1d084e6636407a8c6eb3d8522e555e62da0808d25"
  },
  "source-audit.py": {
    "bytes": 19029,
    "git_blob": "070338b40df06bf5daa3c892dcff96f3ded591eb",
    "mode": 420,
    "sha256": "0c85900c3f509dea5284cabe2fd8380e8202bcfbcb0d28903b9a99d293d6e91f"
  },
  "source-bundle.json": {
    "bytes": 189334,
    "git_blob": "b8631728f7dab5d8863abbeff57eec3b0c2e47db",
    "mode": 420,
    "sha256": "62e026b7d50ab5a8b9192478fb5f5cee8c3d22417fad7ff28c074a2db6cf0484"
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
require(payload["schema"] == "heptakernel.linux-kstrtobool-v1-preparation-bootstrap-input.v1",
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
    receipt = {"schema": "heptakernel.linux-kstrtobool-v1-preparation-bootstrap-receipt.v1",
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
