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
    "bytes": 58021,
    "git_blob": "156055cff2d600a42a36dec06455f6a0e2d5f146",
    "mode": 420,
    "sha256": "c5ee3e1ab4285d9eaca6024fd93fc6e3a69272d42176302d54425f48cd92ba0e"
  },
  "selection.json": {
    "bytes": 315594,
    "git_blob": "9f0d2c7fe31f61520a753574d62127e55a0e9e5f",
    "mode": 420,
    "sha256": "b59222587f98ecbb2df7b07035b4c819aa5467ec478ffe71a66a644eb978f284"
  },
  "source-audit.py": {
    "bytes": 49296,
    "git_blob": "b076051e33aa753d92aa18df9d4317390d7ab228",
    "mode": 420,
    "sha256": "ae2ae84c24156e368e0969035d331a93707818f7422b065c882238875e990a0c"
  },
  "source-bundle.json": {
    "bytes": 1781813,
    "git_blob": "32c0445099714abd19abab4a8d32afad739491c2",
    "mode": 420,
    "sha256": "6bfac7ae9798ed20f660787fea461455a1b197c6131a73b8b8d9fc44b53fc3e8"
  }
}''')
EXTERNAL_BUNDLE_PARTS = json.loads(r'''[
  {
    "identity": {
      "bytes": 900000,
      "git_blob": "03057bd6eb8fd473e5aab154fbc1d78877a19f04",
      "mode": 384,
      "sha256": "6834386f23d0796f896b1238c9164ef1423891f41d57905d2e0dd5c3b03ba570"
    },
    "name": "bitmap-arr64-core58-r2-bundle.part-000-03057bd6eb8fd473e5aab154fbc1d78877a19f04.original"
  },
  {
    "identity": {
      "bytes": 881813,
      "git_blob": "3760673e82deac07fcfa2da405f4d0e6aa59fe0e",
      "mode": 384,
      "sha256": "7f96435ab24541f80e22732ba6cf29c085b5aa4d865ebaadceb6ad8dadd197a3"
    },
    "name": "bitmap-arr64-core58-r2-bundle.part-001-3760673e82deac07fcfa2da405f4d0e6aa59fe0e.original"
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
        payload["schema"] == "heptakernel.linux-bitmap-arr64-v1-preparation-bootstrap-input.v1",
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
        BASE.name == "linux-bitmap-arr64-v1-source-r2", "fixed hashed selection binds the only task root")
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
require(before == EXPECTED, "exact four required review inputs before preparation")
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
    receipt = {"schema": "heptakernel.linux-bitmap-arr64-v1-preparation-bootstrap-receipt.v1",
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
