import hashlib
import json
from pathlib import Path
import stat
import sys

if len(sys.argv) != 2:
    raise ValueError("one explicit reviewed task base")
BASE = Path(sys.argv[1])
EXPECTED = json.loads(r'''{
  "prepare.py": {
    "bytes": 47372,
    "git_blob": "cc78b501db430d119426f663aa8e2f7362ca12d0",
    "mode": 420,
    "sha256": "3468decff80d201254a5740d1c0eb515eb8fa87a7f893afcc6df731d301b3441"
  },
  "selection.json": {
    "bytes": 39784,
    "git_blob": "924efc0b6c778d283fdd408f97b96921caf1f336",
    "mode": 420,
    "sha256": "62fbc8a94bc3f9fa71c6adfc0b026071a541b223adc623407eba2c7d153d2cc3"
  },
  "source-audit.py": {
    "bytes": 37206,
    "git_blob": "6bd7d2dec2b12f1a2c48010016c95a28e79d4e43",
    "mode": 420,
    "sha256": "f37faede6a068f6f7b78c398adff82f7c8e215beb33615250204c545fa8efd42"
  },
  "source-bundle.json": {
    "bytes": 977152,
    "git_blob": "786d1ad0170d7e1c944e849d024ac6bff832b82e",
    "mode": 420,
    "sha256": "198670f42e9592489eb3e9b95335f33a6b588e6612ca81d1363c2b512af64d36"
  }
}''')
EXTERNAL_BUNDLE_NAME = "bitmap-binary-core40-bundle-786d1ad0170d7e1c944e849d024ac6bff832b82e.original"
EXTERNAL_BUNDLE_IDENTITY = json.loads(r'''{
  "bytes": 977152,
  "git_blob": "786d1ad0170d7e1c944e849d024ac6bff832b82e",
  "mode": 384,
  "sha256": "198670f42e9592489eb3e9b95335f33a6b588e6612ca81d1363c2b512af64d36"
}''')
INLINE_NAMES = ("prepare.py", "selection.json", "source-audit.py")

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
require(type(payload) is dict and set(payload) == {"schema", "base", "files", "external_bundle"} and
        payload["schema"] == "heptakernel.linux-bitmap-binary-v1-preparation-bootstrap-input.v1",
        "exact external-data bootstrap schema")
require(payload["base"] == str(BASE), "fixed fresh base")
supplied = {row["name"]: row for row in payload["files"]}
require(len(supplied) == len(payload["files"]) == len(INLINE_NAMES) and set(supplied) == set(INLINE_NAMES),
        "all and only three reviewed inline preparation texts")
raw_files = {}
for name in INLINE_NAMES:
    pin = EXPECTED[name]
    require(Path(name).name == name and name not in ("", ".", ".."), "review basename")
    row = supplied[name]
    raw = row["content"].encode("utf-8")
    require({key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")} ==
            identity(raw, pin["mode"]) == pin, "whole reviewed input bytes/mode")
    raw_files[name] = raw
require(payload["external_bundle"] == {"name": EXTERNAL_BUNDLE_NAME, "identity": EXTERNAL_BUNDLE_IDENTITY},
        "only the exact previously staged original source bundle may be external")
external = BASE.parent / EXTERNAL_BUNDLE_NAME
external_stat = external.lstat()
version_fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
external_before_version = {key: getattr(external_stat, key) for key in version_fields}
external_raw, external_before = stable(external)
require(external_before == EXTERNAL_BUNDLE_IDENTITY and
        identity(external_raw, EXPECTED["source-bundle.json"]["mode"]) == EXPECTED["source-bundle.json"],
        "complete external original bytes and exact private physical mode")
raw_files["source-bundle.json"] = external_raw
bound_selection = json.loads(raw_files["selection.json"])
require(bound_selection["base"] == str(BASE) and bound_selection["root"] == str(BASE / "HeptaKernel") and
        BASE.name == "linux-bitmap-binary-v1-source-r1", "fixed hashed selection binds the only task root")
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
require(before == EXPECTED, "exact four required review inputs before preparation")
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
    external_after_raw, external_after = stable(external)
    external_last_stat = external.lstat()
    external_after_version = {key: getattr(external_last_stat, key) for key in version_fields}
    external_unchanged = (external_after_raw == external_raw and
                          external_before == external_after == EXTERNAL_BUNDLE_IDENTITY and
                          external_before_version == external_after_version)
    receipt = {"schema": "heptakernel.linux-bitmap-binary-v1-preparation-bootstrap-receipt.v1",
               "stdin": {k: v for k, v in identity(stdin_raw, 0o644).items() if k != "mode"},
               "review_before": before, "review_after": after,
               "unchanged": before == after == EXPECTED and external_unchanged, "preparation_exit": exit_code,
               "external_bundle": {"path": str(external), "before": external_before, "after": external_after,
                                   "before_version": external_before_version, "after_version": external_after_version,
                                   "complete_original_bytes_unchanged": external_unchanged},
               "inline_file_count": 3, "external_original_file_count": 1, "review_file_count": 4,
               "project_functions_executed": 0, "compiler": 0, "decoder": 0,
               "gate": 0, "subject_load": 0, "subject_call": 0, "guest": 0}
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    path = BASE / "bootstrap-receipt.json"
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o644)
    require(stable(path)[1] == identity(raw, 0o644), "bootstrap receipt full readback")
    require(before == after == EXPECTED and external_unchanged, "complete review and external original files unchanged")
