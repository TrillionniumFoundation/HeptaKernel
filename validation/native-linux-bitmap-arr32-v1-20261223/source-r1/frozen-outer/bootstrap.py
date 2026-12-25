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
    "bytes": 57676,
    "git_blob": "53210aa731f70a65b4d20e7de0947f782f0aef9c",
    "mode": 420,
    "sha256": "47ce7f68f958bd1f047932487126f1332b89169b32943e361810bd93c1173b8f"
  },
  "selection.json": {
    "bytes": 311767,
    "git_blob": "8b9db3158d36cec036a8a71f9c47f0030a5e0a38",
    "mode": 420,
    "sha256": "9725abbe821d176a0d9092ec72f67fc20fe0b9a3dd74be49f9e702de390b44d3"
  },
  "source-audit.py": {
    "bytes": 49296,
    "git_blob": "20db79a0af84784e82d9a7b6a9d2814f4ab308d6",
    "mode": 420,
    "sha256": "b83127d4382211142391b3c82001b08fef804c082efab8a697801e44c11f3665"
  },
  "source-bundle.json": {
    "bytes": 1344038,
    "git_blob": "9cb2895ae2dbdb41d205e66a2b7378ab38b3579f",
    "mode": 420,
    "sha256": "4497388a50e0ba0399d697024deb2ea6c4c6b4b4d6cf7098bfe3aa7c3187df29"
  }
}''')
EXTERNAL_BUNDLE_PARTS = json.loads(r'''[
  {
    "identity": {
      "bytes": 900000,
      "git_blob": "ec8f3fcbec4accc708c62bed444cac7683cf768e",
      "mode": 384,
      "sha256": "240d34ed27369df77b967ac67794b943e2ec98f5ef7c5b9f6743d0b36c1d021b"
    },
    "name": "bitmap-arr32-core55-bundle.part-000-ec8f3fcbec4accc708c62bed444cac7683cf768e.original"
  },
  {
    "identity": {
      "bytes": 444038,
      "git_blob": "e9ff5293467228ce82d8dc4ebc7c35ee526d1f28",
      "mode": 384,
      "sha256": "a449c34f59a06ad19677600ceb200c902a9a847198b2141a12a7adab5f88439e"
    },
    "name": "bitmap-arr32-core55-bundle.part-001-e9ff5293467228ce82d8dc4ebc7c35ee526d1f28.original"
  }
]''')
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
        payload["schema"] == "heptakernel.linux-bitmap-arr32-v1-preparation-bootstrap-input.v1",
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
require(payload["external_bundle"] == {"parts": EXTERNAL_BUNDLE_PARTS,
                                             "logical_identity": EXPECTED["source-bundle.json"]},
        "only the two exact previously staged original source slices may be external")
version_fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
external_rows = []
for part in EXTERNAL_BUNDLE_PARTS:
    require(Path(part["name"]).name == part["name"] and part["name"] not in ("", ".", ".."),
            "fixed original slice basename")
    external = BASE.parent / part["name"]
    first_stat = external.lstat()
    before_version = {key: getattr(first_stat, key) for key in version_fields}
    part_raw, before_identity = stable(external)
    require(before_identity == part["identity"], "complete original slice bytes and private physical mode")
    external_rows.append({"path": external, "raw": part_raw, "before": before_identity,
                          "before_version": before_version, "declared": part["identity"]})
external_raw = b"".join(row["raw"] for row in external_rows)
require(len(external_rows) == 2 and
        identity(external_raw, EXPECTED["source-bundle.json"]["mode"]) == EXPECTED["source-bundle.json"],
        "ordered original byte concatenation equals the complete fixed source bundle")
raw_files["source-bundle.json"] = external_raw
bound_selection = json.loads(raw_files["selection.json"])
require(bound_selection["base"] == str(BASE) and bound_selection["root"] == str(BASE / "HeptaKernel") and
        BASE.name == "linux-bitmap-arr32-v1-source-r1", "fixed hashed selection binds the only task root")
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
    external_receipts = []
    external_unchanged = True
    for item in external_rows:
        after_raw, after_identity = stable(item["path"])
        last_stat = item["path"].lstat()
        after_version = {key: getattr(last_stat, key) for key in version_fields}
        unchanged = (after_raw == item["raw"] and
                     item["before"] == after_identity == item["declared"] and
                     item["before_version"] == after_version)
        external_unchanged = external_unchanged and unchanged
        external_receipts.append({"path": str(item["path"]), "before": item["before"], "after": after_identity,
                                  "before_version": item["before_version"], "after_version": after_version,
                                  "complete_original_bytes_unchanged": unchanged})
    receipt = {"schema": "heptakernel.linux-bitmap-arr32-v1-preparation-bootstrap-receipt.v1",
               "stdin": {k: v for k, v in identity(stdin_raw, 0o644).items() if k != "mode"},
               "review_before": before, "review_after": after,
               "unchanged": before == after == EXPECTED and external_unchanged, "preparation_exit": exit_code,
               "external_bundle": {"logical_identity": EXPECTED["source-bundle.json"],
                                   "parts": external_receipts, "ordered_join_equal": True,
                                   "complete_original_bytes_unchanged": external_unchanged},
               "inline_file_count": 3, "external_original_file_count": 2, "review_file_count": 4,
               "project_functions_executed": 0, "compiler": 0, "decoder": 0,
               "gate": 0, "subject_load": 0, "subject_call": 0, "guest": 0}
    raw = (json.dumps(receipt, sort_keys=True, indent=2) + "\n").encode()
    path = BASE / "bootstrap-receipt.json"
    with path.open("xb") as stream:
        stream.write(raw)
    path.chmod(0o644)
    require(stable(path)[1] == identity(raw, 0o644), "bootstrap receipt full readback")
    require(before == after == EXPECTED and external_unchanged, "complete review and external original files unchanged")
