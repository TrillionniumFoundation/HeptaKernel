#!/usr/bin/python3.13
"""Normalize only new task-copy modes, then inspect bytes and AST; never execute candidates."""
import ast
import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import sys
import traceback

ROOT = Path("/tmp/heptakernel-hia-bitmap-time-library-8180-01")
EXPECTED = json.loads(r'''[
  {
    "relative_path": "repo/tools/build_hia_libraries.py",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/tools/build_hia_libraries.py",
    "bytes": 33011,
    "sha256": "415727a8905b051c20dfa0fc021afa8d0e39970a7625fda0a289c751e6999a3f",
    "git_blob": "9409ff448da41343935c761ab458cefb1dce706a"
  },
  {
    "relative_path": "repo/tools/hia_libraries.mk",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/tools/hia_libraries.mk",
    "bytes": 1101,
    "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
    "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
  },
  {
    "relative_path": "repo/compatibility/hia-library-components.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/compatibility/hia-library-components.json",
    "bytes": 16096,
    "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
    "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
  },
  {
    "relative_path": "repo/compatibility/hia-bitmap-time-library-components.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/compatibility/hia-bitmap-time-library-components.json",
    "bytes": 21960,
    "sha256": "91f28738a878dbf79a038d302a8a746699088a35fcfc39cb30dd50ef8203d132",
    "git_blob": "a3dd1c045105eeb33873f412500c51a62fbf8ee2"
  },
  {
    "relative_path": "baseline/build_hia_libraries.py",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/baseline/build_hia_libraries.py",
    "bytes": 33005,
    "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
    "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
  },
  {
    "relative_path": "baseline/scalar-three-components.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/baseline/scalar-three-components.json",
    "bytes": 6841,
    "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
    "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
  },
  {
    "relative_path": "fixture_once.py",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/fixture_once.py",
    "bytes": 29521,
    "sha256": "e5d1451e189d9e1263fbd72014e19533bd175e9accea8ec20e953ee594f0f375",
    "git_blob": "9cabf4da7a480e137d6734f66dd1b3563dbfc35b"
  },
  {
    "relative_path": "builder-source-relation.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/builder-source-relation.json",
    "bytes": 1421,
    "sha256": "6e7d8d29e8925b8fced354421458e0f50004f03cbb35b604040ce696b17728a8",
    "git_blob": "fe110f63f1114b1df4030422a0bd478e7e6a0942"
  },
  {
    "relative_path": "qualification-binding.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/qualification-binding.json",
    "bytes": 34100,
    "sha256": "5e4ea1fcfcaef44c39d2a7c9fafbd5da599b903e43f900180202b7a196fb00f0",
    "git_blob": "969445eef179d80a352ff67bf6acfcb28b5d040d"
  },
  {
    "relative_path": "repo/docs/build.md",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/docs/build.md",
    "bytes": 70883,
    "sha256": "04bd7bc6bc01efb698751f795e401c6b0534a5c72a7e384f065ba6b042e93d8d",
    "git_blob": "92b7cc4bd3085fdc4978e5dc094ba57177077ce3"
  },
  {
    "relative_path": "fixed-object-reconstruction.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/fixed-object-reconstruction.json",
    "bytes": 10724,
    "sha256": "4880493ae62e1510ec243c0b6c8ebd3d85fde22260f9e03204ef8ec49543560f",
    "git_blob": "b6721dcdf037f1ff38fd26c703829d383fd2ba4d"
  },
  {
    "relative_path": "fixture-plan.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/fixture-plan.json",
    "bytes": 5471,
    "sha256": "ae33d78c6bfb5feaecd2004999b4ff4b167dbb4b3918cbc5c261d15b3d3deced",
    "git_blob": "5556f6fb96203d81711ccfff75d9353a7968d94c"
  },
  {
    "relative_path": "repo/src/linux_bitmap_initialize.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_bitmap_initialize.hepta.in",
    "bytes": 2548,
    "sha256": "d333965ea659cc1bc182117060d0a2683b524fd1aaa5628e925f89dc08c18bc6",
    "git_blob": "b77f33f0e37961585136dcc7b9e28d9f817f00e0"
  },
  {
    "relative_path": "repo/src/linux_bitmap_empty_full.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_bitmap_empty_full.hepta.in",
    "bytes": 878,
    "sha256": "5c811282da53a49a9a9b53fe44a84a7b058e6fbaca842118166a8e9d0e3565a4",
    "git_blob": "c1025f294f7a5a8fe338b0d8a59ebd3982d9288a"
  },
  {
    "relative_path": "repo/src/linux_bitmap_range_packed.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_bitmap_range_packed.hepta.in",
    "bytes": 5133,
    "sha256": "93f1b4e206fb4a882308c9958a774181714264a51449596428c6102bf2346566",
    "git_blob": "216f53fb8cb944420a3a355e2905f3febd26cd20"
  },
  {
    "relative_path": "repo/src/linux_bitmap_copy_complement_packed.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_bitmap_copy_complement_packed.hepta.in",
    "bytes": 6896,
    "sha256": "fe0b516b5c93820a9b26b465f2a403185944f4dda596be59b6b47d90effdd322",
    "git_blob": "1b2de6a5d6060ff20f0f03786ec03b70f9779062"
  },
  {
    "relative_path": "repo/src/linux_bitmap_shift_inplace_packed.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_bitmap_shift_inplace_packed.hepta.in",
    "bytes": 11644,
    "sha256": "c6b9b946cc0ff3c7d01ac705b7d6cc120db3970240f3c2aa209968b10a482be2",
    "git_blob": "3d0e2796f02bae2b131c1ace0fc85e630893b9f4"
  },
  {
    "relative_path": "repo/src/linux_bitmap_logic_inplace_words.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_bitmap_logic_inplace_words.hepta.in",
    "bytes": 4178,
    "sha256": "a44b252acc168a1383ac4811a8430af06bdff758c5207219ff4eaae8294127c1",
    "git_blob": "862977179e4737fd3d1b7e1212e65492196daab2"
  },
  {
    "relative_path": "repo/src/linux_time_predicates.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_time_predicates.hepta.in",
    "bytes": 4788,
    "sha256": "f3e974cb000bd0840f3dd8162e77f3a7c46274654888855250422b8e6ea301d4",
    "git_blob": "19fa2ecba1161d327b310280e9103b04ff422fdf"
  },
  {
    "relative_path": "repo/src/linux_find_bit.hepta.in",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/repo/src/linux_find_bit.hepta.in",
    "bytes": 6205,
    "sha256": "1e6d28c33c3b5e7826b051529c14f6ca91a831bcd43948f513c8216a23d2d1c8",
    "git_blob": "e23078d8cf68932002bdc6d9ebf8673129fa2f88"
  },
  {
    "relative_path": "saved-objects/bitmap-initialize.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/bitmap-initialize.o.b64",
    "bytes": 4269,
    "sha256": "246d23cf01e8fee49671812b56faa42401c267cfa46ba79c8af6856341e5dc39",
    "git_blob": "167102ac3662545060122daf246076fb27889f1c"
  },
  {
    "relative_path": "saved-objects/bitmap-range-packed.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/bitmap-range-packed.o.b64",
    "bytes": 6881,
    "sha256": "32637be1420ecb635e6219b311b97f3d99e8ab9d7576fb70b2607b59d6b8ae4d",
    "git_blob": "e55a4359900dcf0f55627ea59a301dd58207c67c"
  },
  {
    "relative_path": "saved-objects/bitmap-copy-complement-packed.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/bitmap-copy-complement-packed.o.b64",
    "bytes": 11001,
    "sha256": "22312c0d1338966944fd7ce6f1bf3900bebebe83b6318714dc6875faf776980d",
    "git_blob": "5d6ab4e03fa194208ffaf35c2ae1f971e0f53d8e"
  },
  {
    "relative_path": "saved-objects/bitmap-shift-inplace-packed.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/bitmap-shift-inplace-packed.o.b64",
    "bytes": 14745,
    "sha256": "3ad6a3244f0f45a0ea099bc85f054a0542e6bab795eb3b5f9b644a6bbf235d75",
    "git_blob": "786e510f6da42f5d199f235777f9d43cc82b4087"
  },
  {
    "relative_path": "saved-objects/bitmap-logic-inplace-words.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/bitmap-logic-inplace-words.o.b64",
    "bytes": 6797,
    "sha256": "81793a6392d1a29ddaada0ffe443541220e40167d33029eca466f048df8e7eef",
    "git_blob": "f64b933a963b1302702ca414e7a155c903128279"
  },
  {
    "relative_path": "saved-objects/time-predicates.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/time-predicates.o.b64",
    "bytes": 10585,
    "sha256": "c9c42ec71745c090c094b5d9ed231dc8fca9c5de386617fd45c7067e0419cdb9",
    "git_blob": "99a90e2fa699d7f2a6d31eb33dcc3efc1bf15fe1"
  },
  {
    "relative_path": "saved-objects/bitmap-empty-full.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/bitmap-empty-full.o.b64",
    "bytes": 3617,
    "sha256": "c3e7957ac0681e2e6f1e89ce1f59a7fd065fe7e526183f989a6a9e2d42a465c4",
    "git_blob": "86df726afd87204b0261538bc09c9053289012ec"
  },
  {
    "relative_path": "saved-objects/find-bit.o.b64",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/saved-objects/find-bit.o.b64",
    "bytes": 8813,
    "sha256": "3f6850b0402ef1de8ca6c4326bef4b8b5fb9528450a768a9363f8011ed185a29",
    "git_blob": "427c5f2858c11a2b79ccc8ac4d818e85afb86099"
  },
  {
    "relative_path": "source-inputs.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/source-inputs.json",
    "bytes": 18563,
    "sha256": "905b1efd43b6d787c28695d422179759fa301e841ae917c9a1cf4b86170df66b",
    "git_blob": "0042e326dcd24d24da7bbfff08f37e112ee988a4"
  },
  {
    "relative_path": "current-execution-request.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/current-execution-request.json",
    "bytes": 11737,
    "sha256": "32eb840762c6b7d04f040dbdc3ed6a93035569e1c17b969f80bd6b60937ed2fe",
    "git_blob": "fa3eaeff0c7e6b1a0e20c2343a7426bdfd97a705"
  },
  {
    "relative_path": "request-source-relation.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/request-source-relation.json",
    "bytes": 23674,
    "sha256": "90a5d366bc5ef06b3eb7e82b8d976a557ea8961f81c4f798f190b05e34cb647d",
    "git_blob": "cfb100f5539a2604b10695cc1f2e0317bd3a6e4c"
  },
  {
    "relative_path": "source-stage-start.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/source-stage-start.json",
    "bytes": 974,
    "sha256": "d87ece31a31c4f5d683820ff7023d0f8322c2c829f0af52ca4d6573287343117",
    "git_blob": "6e827a9821d84d9cc3233bb1f36e0d5b01b72bbb"
  },
  {
    "relative_path": "qualification-recovery-report.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/qualification-recovery-report.json",
    "bytes": 34231,
    "sha256": "0e5a4deec7e3e3a306520f928b4ac7bfa925c2ed27eb5b7e773cea0cc141829b",
    "git_blob": "df3d58593a744f9540797ac64f995ad1ac1dd88c"
  },
  {
    "relative_path": "source-ready.json",
    "path": "/tmp/heptakernel-hia-bitmap-time-library-8180-01/source-ready.json",
    "bytes": 10062,
    "sha256": "c9aeddfc587d2ab170f7f593e0f4ad922bda66190640586f2e3a935fbfb456ab",
    "git_blob": "4244a869c85d6b8c5ee4d69ac34d3f1b4bc795ee"
  }
]''')
EXPECTED_TOOLS = json.loads(r'''[
  {
    "allocated_bytes": 6836224,
    "bytes": 6832784,
    "git_blob": "ee8afb83ea219b70c13b3ac69c4df11498b05fea",
    "mode": 493,
    "path": "/usr/bin/python3.13",
    "requested_path": "/usr/bin/python3.13",
    "role": "python",
    "sha256": "889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"
  },
  {
    "allocated_bytes": 278528,
    "bytes": 278448,
    "git_blob": "01f9a02f178d5c322576bbeb14f27d1ac7e978aa",
    "mode": 493,
    "path": "/usr/bin/make",
    "requested_path": "/usr/bin/make",
    "role": "make",
    "sha256": "8a229baf64671988cfb5af43ba3070c6ce7214cf32bcf96155115559d1466fa7"
  },
  {
    "allocated_bytes": 1298432,
    "bytes": 1298416,
    "git_blob": "f486ce392509734fbb14849290d2e397c380ff54",
    "mode": 493,
    "path": "/usr/bin/bash",
    "requested_path": "/usr/bin/bash",
    "role": "bash",
    "sha256": "223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f"
  },
  {
    "allocated_bytes": 131072,
    "bytes": 129736,
    "git_blob": "965067be6aaf758adf88a3ff5539f41b25770579",
    "mode": 493,
    "path": "/usr/bin/dash",
    "requested_path": "/bin/sh",
    "role": "make_shell",
    "sha256": "a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7"
  },
  {
    "allocated_bytes": 811008,
    "bytes": 810457,
    "git_blob": "56a78bd57f33313b8ecbec3a87cf10794940956f",
    "mode": 384,
    "path": "/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2",
    "requested_path": "/tmp/heptakernel-qualification-recovered-8180-01/original49/ordinary/compiler-rebuilt-2",
    "role": "original_compiler",
    "sha256": "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
  }
]''')
REPORT = ROOT / "preflight-report.json"
PHASE = "initial"
MAX_FILE = 8 * 1024 * 1024
RESERVE = 10 * 1024 * 1024

def need(value, message):
    if not value:
        raise AssertionError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def read_regular(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_size <= MAX_FILE, "bounded regular file: " + str(path))
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns, s.st_blocks)
    with path.open("rb") as f:
        need(fields(os.fstat(f.fileno())) == fields(before), "open identity")
        raw = f.read(MAX_FILE + 1)
        after_fd = os.fstat(f.fileno())
    need(len(raw) == before.st_size and fields(before) == fields(after_fd) == fields(path.lstat()),
         "file changed during full read: " + str(path))
    row = {"path": str(path), **identity(raw), "mode": stat.S_IMODE(before.st_mode),
           "allocated_bytes": before.st_blocks * 512, "device": before.st_dev,
           "inode": before.st_ino, "links": before.st_nlink, "mtime_ns": before.st_mtime_ns,
           "ctime_ns": before.st_ctime_ns}
    return raw, row

def walk():
    files, directories = [], []
    def visit(directory):
        s = directory.lstat()
        need(stat.S_ISDIR(s.st_mode), "real directory required")
        directories.append({"path": str(directory), "relative_path": directory.relative_to(ROOT).as_posix(),
                            "mode": stat.S_IMODE(s.st_mode), "allocated_bytes": s.st_blocks * 512})
        for entry in sorted(os.scandir(directory), key=lambda e: e.name):
            path = Path(entry.path)
            if stat.S_ISDIR(path.lstat().st_mode):
                visit(path)
            else:
                raw, row = read_regular(path)
                row["relative_path"] = path.relative_to(ROOT).as_posix()
                files.append((raw, row))
    visit(ROOT)
    files.sort(key=lambda x: x[1]["relative_path"])
    directories.sort(key=lambda x: x["relative_path"])
    return files, directories

def tool_rows():
    rows = []
    for wanted in EXPECTED_TOOLS:
        requested = Path(wanted["requested_path"])
        need(str(requested.resolve(strict=True)) == wanted["path"], "current tool resolved path")
        _, row = read_regular(Path(wanted["path"]))
        for field in ("bytes", "sha256", "git_blob", "mode", "allocated_bytes"):
            need(row[field] == wanted[field], "primary tool changed: " + wanted["role"] + ":" + field)
        row.update(role=wanted["role"], requested_path=wanted["requested_path"])
        rows.append(row)
    need(len(rows) == 5, "five primary tools")
    return rows

def write_new(path, raw):
    with path.open("xb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    saved, row = read_regular(path)
    need(saved == raw, "saved preflight whole-byte readback")
    row["relative_path"] = path.relative_to(ROOT).as_posix()
    return row

def alarm_handler(signum, frame):
    raise TimeoutError("data preflight exceeded 90 seconds")

def main():
    global PHASE
    signal.signal(signal.SIGALRM, alarm_handler)
    signal.alarm(90)
    need(sys.executable == "/usr/bin/python3.13", "fixed interpreter")
    need(not REPORT.exists() and not REPORT.is_symlink(), "fresh preflight output")
    files, directories = walk()
    desired = {r["relative_path"]: r for r in EXPECTED}
    method_relative = Path(__file__).resolve(strict=True).relative_to(ROOT).as_posix()
    need(method_relative == "preflight_inputs.py", "fixed data method path")
    need(set(r["relative_path"] for _, r in files) == set(desired) | {method_relative},
         "exact materialized file set")
    original_materialized_modes = []
    PHASE = "verify-and-normalize-new-source-copies"
    for raw, row in files:
        relative = row["relative_path"]
        if relative in desired:
            for key in ("bytes", "sha256", "git_blob"):
                need(row[key] == desired[relative][key], "materialized bytes differ: " + relative)
        original_materialized_modes.append({"relative_path": relative, "mode": row["mode"]})
        os.chmod(row["path"], 0o600)
    for row in directories:
        os.chmod(row["path"], 0o700)
    before, before_directories = walk()
    need(all(r["mode"] == 0o600 for _, r in before) and
         all(r["mode"] == 0o700 for r in before_directories), "new task copy permissions")
    payload = {r["relative_path"]: raw for raw, r in before}
    before_rows = [r for _, r in before]
    tools_before = tool_rows()
    PHASE = "static-source-only-checks"
    ast_records = []
    trees = {}
    for relative in ("repo/tools/build_hia_libraries.py", "fixture_once.py"):
        tree = ast.parse(payload[relative].decode("utf-8"), filename=str(ROOT / relative), mode="exec")
        trees[relative] = tree
        ast_records.append({"relative_path": relative, "nodes": sum(1 for _ in ast.walk(tree)),
                            "scope": "AST only, no import, eval, candidate function call or machine execution"})
    def literal_global(tree, name):
        nodes = [x.value for x in tree.body if isinstance(x, ast.Assign) and
                 any(isinstance(t, ast.Name) and t.id == name for t in x.targets)]
        need(len(nodes) == 1, "unique static global " + name)
        return ast.literal_eval(nodes[0])
    need(literal_global(trees["repo/tools/build_hia_libraries.py"], "MAX_COMPONENTS") == 10 and
         literal_global(trees["repo/tools/build_hia_libraries.py"], "MAX_MANIFEST_COMPONENTS") == 64,
         "unchanged static product limits")
    need(literal_global(trees["fixture_once.py"], "PLANNED_CASES") == 51, "planned fixture case count")
    definition = [node for node in trees["fixture_once.py"].body
                  if isinstance(node, ast.FunctionDef) and node.name == "define_cases"]
    need(len(definition) == 1, "unique fixture case-definition AST")
    static_globals = {"ALL_IDS": literal_global(trees["fixture_once.py"], "ALL_IDS")}
    registrations = []
    def case_value(node, values):
        if isinstance(node, ast.Constant):
            need(type(node.value) in (str, int, bool), "bounded case constant")
            return node.value
        if isinstance(node, ast.Name):
            need(node.id in values, "bound case name")
            return values[node.id]
        if isinstance(node, (ast.Tuple, ast.List)):
            need(len(node.elts) <= 64, "bounded case tuple")
            return [case_value(value, values) for value in node.elts]
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left, right = case_value(node.left, values), case_value(node.right, values)
            need(type(left) is str and type(right) is str, "case name concatenation only")
            return left + right
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "str":
            need(len(node.args) == 1 and not node.keywords, "literal str conversion only")
            value = case_value(node.args[0], values)
            need(type(value) in (str, int, bool), "case string value")
            return str(value)
        raise ValueError("unsupported static case expression")
    def bind_case(target, value, values):
        if isinstance(target, ast.Name):
            values[target.id] = value
        else:
            need(isinstance(target, ast.Tuple) and type(value) is list
                 and len(target.elts) == len(value) <= 4, "bounded case tuple binding")
            for name, item in zip(target.elts, value):
                need(isinstance(name, ast.Name), "simple tuple binding")
                values[name.id] = item
    def case_statements(statements, values, depth=0):
        need(depth <= 2, "bounded static registration nesting")
        for node in statements:
            if isinstance(node, (ast.FunctionDef, ast.Assign, ast.Return)):
                continue
            if isinstance(node, ast.For):
                need(not node.orelse, "no registration loop else")
                sequence = case_value(node.iter, values)
                need(type(sequence) is list and len(sequence) <= 64, "bounded registration loop")
                for value in sequence:
                    local_values = dict(values)
                    bind_case(node.target, value, local_values)
                    case_statements(node.body, local_values, depth + 1)
            else:
                need(isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                     and isinstance(node.value.func, ast.Name)
                     and node.value.func.id in ("positive", "negative"), "static registration form")
                call = node.value
                name = case_value(call.args[0], values)
                need(type(name) is str and len(name) <= 128, "bounded static case name")
                registrations.append({"name": name, "result": "EXPECTED_ACCEPTANCE"
                                      if call.func.id == "positive" else "EXPECTED_REJECTION"})
                need(len(registrations) <= 512, "bounded expanded registrations")
    case_statements(definition[0].body, static_globals)
    fixture_plan = json.loads(payload["fixture-plan.json"])
    need(registrations == fixture_plan["cases"] and len(registrations) == 51
         and sum(row["result"] == "EXPECTED_ACCEPTANCE" for row in registrations) == 17
         and sum(row["result"] == "EXPECTED_REJECTION" for row in registrations) == 34,
         "complete frozen static 17/34 case registration")
    need(len({row["name"] for row in registrations}) == 51, "unique planned case names")
    source_map = json.loads(payload["source-inputs.json"])
    need(source_map["required_file_count"] == 28 and source_map["HIA_source_files"] == 8,
         "complete source map")
    for row in source_map["required_files"]:
        actual = payload[row["local_relative"]]
        for key, value in identity(actual).items():
            need(value == row[key], "source map bytes")
    request = json.loads(payload["current-execution-request.json"])
    need(request["requests"][1]["planned_HIA_compiler_calls"] == 16 and
         request["requests"][1]["argv"].count("HIA_LIBRARY_COMPILER=" + EXPECTED_TOOLS[-1]["path"]) == 1 and
         request["requests"][1]["argv"].count("HIA_LIBRARY_COMPONENTS=bitmap-initialize,bitmap-empty-full,bitmap-range-packed,bitmap-copy-complement-packed,bitmap-shift-inplace-packed,bitmap-logic-inplace-words,time-predicates") == 1,
         "exact selected request binding")
    core = json.loads(payload["repo/compatibility/hia-library-components.json"])
    supplement = json.loads(payload["repo/compatibility/hia-bitmap-time-library-components.json"])
    history = json.loads(payload["baseline/scalar-three-components.json"])
    need(len(core["components"]) == 10 and [row["id"] for row in supplement["components"]] ==
         ["bitmap-initialize","bitmap-empty-full","bitmap-range-packed","bitmap-copy-complement-packed","bitmap-shift-inplace-packed","bitmap-logic-inplace-words","time-predicates","find-bit"], "separate inventories")
    need([row["id"] for row in history["components"]] ==
         ["generic-qualified", "bit-scan", "reciprocal"], "immutable historical scalar-three snapshot")
    need(core["compiler"] == history["compiler"] == supplement["compiler"], "same manifest compiler")
    previous_builder = payload["baseline/build_hia_libraries.py"]
    for before_text, after_text in literal_global(trees["fixture_once.py"], "BUILDER_CONTEXTS"):
        before_bytes, after_bytes = before_text.encode("ascii"), after_text.encode("ascii")
        need(previous_builder.count(before_bytes) == 1, "unique baseline builder context")
        previous_builder = previous_builder.replace(before_bytes, after_bytes)
    need(previous_builder == payload["repo/tools/build_hia_libraries.py"], "only two shared builder changes")
    make = payload["repo/tools/hia_libraries.mk"].decode("ascii")
    need(make.count('--manifest "$$HIA_LIBRARY_MANIFEST"') == 2 and
         "HIA_LIBRARY_MANIFEST ?= compatibility/hia-library-components.json\n" in make,
         "quoted Make override with original default")
    future_outputs = [ROOT / "fixture-output-01", ROOT / "ordinary-output-01"]
    need(all(not os.path.lexists(p) for p in future_outputs), "fresh exact future output paths")
    PHASE = "physical-budget-and-post-identity"
    file_allocated = sum(r["allocated_bytes"] for r in before_rows)
    directory_allocated = sum(r["allocated_bytes"] for r in before_directories)
    base_allocated = file_allocated + directory_allocated
    future_streams = 32 * 1024 * 1024
    future_object = 8 * 1024 * 1024
    future_stdin = 8 * 65536
    future_compiler = ((810457 + 4095) // 4096) * 4096
    future_manifest = ((len(payload["repo/compatibility/hia-bitmap-time-library-components.json"]) + 4095) // 4096) * 4096
    reports_and_pending = 4 * 1024 * 1024
    future_total = future_streams + future_object + future_stdin + future_compiler + future_manifest + reports_and_pending
    observer_and_headers = 1024 * 1024
    archive_copies = 6 * (base_allocated + future_total + observer_and_headers)
    needed = max(384 * 1024 * 1024, base_allocated + future_total + observer_and_headers + archive_copies + RESERVE)
    space = os.statvfs(ROOT)
    available = space.f_bavail * space.f_frsize
    need(available >= needed and space.f_favail >= 256, "complete physical capacity admission")
    after, after_directories = walk()
    need(after == before and after_directories == before_directories, "all staged inputs changed")
    tools_after = tool_rows()
    need(tools_after == tools_before, "five tools changed during preflight")
    report = {
        "schema": "hia-bitmap-time-eight-live-preflight-v1",
        "status": "SOURCE_AST_FULL_PHYSICAL_AND_FIVE_TOOL_PREFLIGHT_PASS",
        "task_root": str(ROOT), "inputs": before_rows, "directories": before_directories,
        "original_materialized_modes": original_materialized_modes,
        "copy_mode_normalization": "Only the fresh task copies were chmodded to files0600/directories0700 before the immutable before/after comparison.",
        "all_staged_input_bytes_and_modes_unchanged_after_normalization": True,
        "tools_before": tools_before, "tools_after": tools_after,
        "all_five_tool_complete_bytes_modes_and_resolved_paths_match": True,
        "restored_compiler_receipt": identity(payload["qualification-recovery-report.json"]),
        "restored_compiler_path": EXPECTED_TOOLS[-1]["path"],
        "old_workspace_scene_claimed_intact": False,
        "previous_data_stage_unknown_retained": json.loads(payload["source-stage-start.json"])["previous_data_stage_attempt"],
        "static_AST": ast_records, "planned_fixture": {"cases":51, "acceptances":17, "rejections":34},
        "fresh_output_paths": [str(p) for p in future_outputs],
        "current_request": identity(payload["current-execution-request.json"]),
        "request_relation": identity(payload["request-source-relation.json"]),
        "physical_budget": {
            "observed_input_files": len(before_rows), "observed_directories": len(before_directories),
            "logical_input_bytes": sum(r["bytes"] for r in before_rows),
            "file_allocated_bytes": file_allocated, "directory_allocated_bytes": directory_allocated,
            "future_stream_cap_bytes": future_streams, "future_object_cap_bytes": future_object,
            "future_exact_stdin_cap_bytes": future_stdin, "future_compiler_copy_bytes": future_compiler,
            "future_manifest_copy_bytes": future_manifest, "reports_and_pending_cap_bytes": reports_and_pending,
            "future_output_total_bytes": future_total, "observer_and_archive_headers_bytes": observer_and_headers,
            "six_archive_copy_bound_bytes": archive_copies, "extra_reserve_bytes": RESERVE,
            "planning_floor_bytes": 384 * 1024 * 1024, "required_available_bytes": needed,
            "observed_available_bytes": available, "observed_free_inodes": space.f_favail,
            "scope": "Actual complete new-task allocation plus bounded future outputs, full archive copies and reserve; not a disk quota or hermetic SDK claim."
        },
        "method": identity(payload[method_relative]),
        "actual_candidate_imports": 0, "actual_candidate_Python_calls": 0,
        "actual_fixture_calls": 0, "actual_Make_calls": 0, "actual_HIA_compiler_calls": 0,
        "actual_GCC_calls": 0, "actual_linker_calls": 0, "actual_native_entries": 0, "actual_guest_entries": 0,
        "subject_replays": 0
    }
    encoded = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    need(len(encoded) <= 262144, "preflight report bound")
    saved_report = write_new(REPORT, encoded)
    final_files, final_dirs = walk()
    final_space = os.statvfs(ROOT)
    need(final_space.f_bavail * final_space.f_frsize >= RESERVE, "final reserve")
    signal.alarm(0)
    PHASE = "complete"
    print(json.dumps({
        "status": report["status"], "report": saved_report, "static_AST": ast_records,
        "tools": len(tools_after), "input_files": len(before_rows),
        "final_inventory": [r for _, r in final_files], "final_directories": final_dirs,
        "final_logical_bytes": sum(r["bytes"] for _, r in final_files),
        "final_allocated_bytes": sum(r["allocated_bytes"] for _, r in final_files) + sum(r["allocated_bytes"] for r in final_dirs),
        "final_available_bytes": final_space.f_bavail * final_space.f_frsize,
        "required_available_bytes": needed, "candidate_calls": 0
    }, sort_keys=True))

try:
    main()
except BaseException as error:
    result = {"status":"PREFLIGHT_FAIL_RETAINED","phase":PHASE,
              "error_type":type(error).__name__,"error":str(error),"traceback":traceback.format_exc(),
              "candidate_calls":0,"subject_replays":0}
    path = ROOT / "preflight-first-failure.json"
    try:
        if not os.path.lexists(path):
            write_new(path, (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
    except BaseException:
        pass
    print(json.dumps(result, sort_keys=True))
    raise
