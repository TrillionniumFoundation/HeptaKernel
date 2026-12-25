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
    "bytes": 48624,
    "git_blob": "220651cddbd0c27ffa48688232045b76f0d326e0",
    "mode": 420,
    "sha256": "1b110585cc0c6c9537cd91e5785e19c930088eb6e5b44767018147338f934a33"
  },
  "selection.json": {
    "bytes": 27733,
    "git_blob": "178d06a3d7375d333c452548594c2de6f9eccd10",
    "mode": 420,
    "sha256": "612f53b3254f6ac38556b685f2cac27ecb21cd37cc5943529788d21813ff1754"
  },
  "source-audit.py": {
    "bytes": 49262,
    "git_blob": "4191868ded184f9d50748aed087a5db913ba3e34",
    "mode": 420,
    "sha256": "e88e40f1b578a82e38ba7b3fc45c2dfe04653774b62b8c183d3e9bc05e2c8fe7"
  },
  "source-bundle.json": {
    "bytes": 822546,
    "git_blob": "36139e761d5d57ddc95472e4c688f9d13362fde1",
    "mode": 420,
    "sha256": "7e24c85dcf2ba6c90cf138d7606feac998c34661650cec4a6eb6e41ad8317031"
  }
}''')
EXTERNAL_BUNDLE_PARTS = json.loads(r'''[
  {
    "identity": {
      "bytes": 822546,
      "git_blob": "36139e761d5d57ddc95472e4c688f9d13362fde1",
      "mode": 384,
      "sha256": "7e24c85dcf2ba6c90cf138d7606feac998c34661650cec4a6eb6e41ad8317031"
    },
    "name": "hex-core59-r1-bundle.part-000-36139e761d5d57ddc95472e4c688f9d13362fde1.original"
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
        payload["schema"] == "heptakernel.linux-hex-v1-preparation-bootstrap-input.v1",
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
        "only the one exact previously staged original source piece may be external")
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
require(len(external_rows) == 1 and
        identity(external_raw, EXPECTED["source-bundle.json"]["mode"]) == EXPECTED["source-bundle.json"],
        "ordered original byte concatenation equals the complete fixed source bundle")
raw_files["source-bundle.json"] = external_raw
bound_selection = json.loads(raw_files["selection.json"])
require(bound_selection["base"] == str(BASE) and bound_selection["root"] == str(BASE / "HeptaKernel") and
        BASE.name == "linux-hex-v1-source-r1", "fixed hashed selection binds the only task root")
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
    receipt = {"schema": "heptakernel.linux-hex-v1-preparation-bootstrap-receipt.v1",
               "stdin": {k: v for k, v in identity(stdin_raw, 0o644).items() if k != "mode"},
               "review_before": before, "review_after": after,
               "unchanged": before == after == EXPECTED and external_unchanged, "preparation_exit": exit_code,
               "external_bundle": {"logical_identity": EXPECTED["source-bundle.json"],
                                   "parts": external_receipts, "ordered_join_equal": True,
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
