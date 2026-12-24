import hashlib
import json
from pathlib import Path
import stat
import sys

BASE = Path("/home/qian-qi/.heptakernel-active-6caa/linux-kstrto32-v1-source-r2")
EXPECTED = json.loads(r'''{
  "drivers-whole-inverse.json": {
    "bytes": 54394,
    "git_blob": "d44813dd8967c162973dbee96df11807489bec55",
    "mode": 420,
    "sha256": "aa7348c70db0d3eff5ce7c343d73848fc30fa7064a01e0c97ea1b924bd89a8d7"
  },
  "parent-prepare.py": {
    "bytes": 25775,
    "git_blob": "461b29fbd8e8c0526e818218c31c5c1312e6c2f5",
    "mode": 420,
    "sha256": "a98e37b84387e004f27d4f6f9830c5109a13040956854dd6da15796855d66cf3"
  },
  "parent-source-audit.py": {
    "bytes": 19760,
    "git_blob": "2ab38dd1d6f1383961344ecc359ad99f24224f35",
    "mode": 420,
    "sha256": "4d438c51d8e03fcfb58bbad49ca10a510c51c56e423fc7b50ef0430326cf3611"
  },
  "prepare.py": {
    "bytes": 34596,
    "git_blob": "09d2f5361bff522a3f6933b10a6b559aa4b56818",
    "mode": 420,
    "sha256": "e83bfde27327c0f0f036052bb3395128e2c2ece92c1ad1f41716ec79a5a36c4b"
  },
  "selection.json": {
    "bytes": 22357,
    "git_blob": "fd0f3dc3b825b8f4a688fde2f74377ce9e162537",
    "mode": 420,
    "sha256": "c6a34ed006ff8fa881a6d072fa7b387c180b56779ee8a6fd4d1f28e237d78db5"
  },
  "source-audit.py": {
    "bytes": 19762,
    "git_blob": "d7c1b9eb3386c1f2c17d987194026d716f1ae002",
    "mode": 420,
    "sha256": "40d2ea5401fb05cc2d87bb5168481e8c9d53c39dd8ebd5a17c0c56b161dfa9a7"
  },
  "source-bundle.json": {
    "bytes": 496575,
    "git_blob": "1064a5eb2e40f5ffec740aad7a78d080132ddc25",
    "mode": 420,
    "sha256": "d0bd34013f653994af3821a57249d86be3ad34f63328d1360930b5f50eedc83d"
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
require(payload["schema"] == "heptakernel.linux-kstrto32-v1-preparation-bootstrap-input.v1",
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
review = BASE / "review-r2"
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
            "--output", str(BASE / "preparation-r2")]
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
    receipt = {"schema": "heptakernel.linux-kstrto32-v1-preparation-bootstrap-receipt.v1",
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
