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

ROOT = Path("/tmp/heptakernel-hia-scalar-three-8180-01")
EXPECTED = json.loads(r'''[
  {
    "relative_path": "repo/tools/build_hia_libraries.py",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/tools/build_hia_libraries.py",
    "bytes": 33005,
    "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
    "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
  },
  {
    "relative_path": "repo/tools/hia_libraries.mk",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/tools/hia_libraries.mk",
    "bytes": 1101,
    "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
    "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
  },
  {
    "relative_path": "repo/compatibility/hia-library-components.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/compatibility/hia-library-components.json",
    "bytes": 16096,
    "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
    "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
  },
  {
    "relative_path": "repo/compatibility/hia-scalar-library-components.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/compatibility/hia-scalar-library-components.json",
    "bytes": 6841,
    "sha256": "16d2dd36b2d19f85cc877149272f643f272635faff98731dc32cf975bc77d45c",
    "git_blob": "e6983a9324ca31f01979ad0235c318c35c2ffe75"
  },
  {
    "relative_path": "repo/docs/build.md",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/docs/build.md",
    "bytes": 67607,
    "sha256": "f8280016427ead72bf614032698e86d819c2e9ff9fd80a81912fc21594776828",
    "git_blob": "760e190a6014cc7543201f390c60c5d517aa0722"
  },
  {
    "relative_path": "repo/compatibility/linux-generic-mul-add-div-abi.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/compatibility/linux-generic-mul-add-div-abi.json",
    "bytes": 7964,
    "sha256": "304376b99bd248273311418149abff0a78ee81bb787a43e53883048241eed6d2",
    "git_blob": "5f0e2a1f368cbb8c70abbb402c6afb02c381991a"
  },
  {
    "relative_path": "repo/compatibility/linux-bit-scan-abi.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/compatibility/linux-bit-scan-abi.json",
    "bytes": 12170,
    "sha256": "e4ae5101ebaf195d5609948bef3b480fad05cd75ea6be1d15c10fa32ca963fc0",
    "git_blob": "e95c58b8895fcbd705ef3c0988166aebfafced66"
  },
  {
    "relative_path": "repo/compatibility/linux-reciprocal-abi.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/compatibility/linux-reciprocal-abi.json",
    "bytes": 10448,
    "sha256": "93d5c1361fb0f0a264ffe51023614231cbd5a113973ac817948aea9aa1c40068",
    "git_blob": "858f93c81e356a697df80fa4f6c2d85083f45a71"
  },
  {
    "relative_path": "repo/src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
    "bytes": 4303,
    "sha256": "e76ee12a4178c4ae71a00db8f0efb87e9ed5ed7acb2b1094bc4c8f765729e326",
    "git_blob": "40d056270374ff1eadb3d8c08ffea7101d7bfa60"
  },
  {
    "relative_path": "repo/src/linux_bit_scan.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/src/linux_bit_scan.hepta.in",
    "bytes": 2118,
    "sha256": "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
    "git_blob": "e14280f013433cae97b001e80c2accbfbb2a4f32"
  },
  {
    "relative_path": "repo/src/linux_reciprocal.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/repo/src/linux_reciprocal.hepta.in",
    "bytes": 3094,
    "sha256": "315a6fd7aec1c5eb3f60984f8d0781c9dd133c2fddce21282016bdb4de4788ef",
    "git_blob": "43aa0429f075ca68dba7953ecfd77115db1875a3"
  },
  {
    "relative_path": "fixture_once.py",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/fixture_once.py",
    "bytes": 18914,
    "sha256": "b2245b2e0c4a6b96f28d151d2ddcb238e3e87f3696fad5fc68456491c144ca6b",
    "git_blob": "bb8a8e15b93eea70662403efb58ff04a8dd13388"
  },
  {
    "relative_path": "baseline/generic-only-components.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/baseline/generic-only-components.json",
    "bytes": 2584,
    "sha256": "4aeb2dbfe9fef4558e7656bd3a06ebad4ed693ba0528632f7f071b7b4a790113",
    "git_blob": "63eb73eda9482971dfdf41d4fbb8ce8306006430"
  },
  {
    "relative_path": "saved-objects/bit-scan.o.b64",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/saved-objects/bit-scan.o.b64",
    "bytes": 4569,
    "sha256": "c2cf7095ead0fa61ada8679854cc1fc2222050f224460f3ec4bac386d1a8a4a7",
    "git_blob": "37e4758df5f85130aa6261b39fd243eddc9b86e5"
  },
  {
    "relative_path": "saved-objects/reciprocal.o.b64",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/saved-objects/reciprocal.o.b64",
    "bytes": 4429,
    "sha256": "75c9662245ebb2c751ada05da18fc9d9e4dfc0db7476042796dcbd20b1e6dd42",
    "git_blob": "5eed8c3e26c5f921f116720098791b064e6ecdb5"
  },
  {
    "relative_path": "source-inputs.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/source-inputs.json",
    "bytes": 7511,
    "sha256": "2c742c40ab83cb24185a18cc0515516ca04267d5a56099330a7d96abd3ffa9ce",
    "git_blob": "2bdb93a0a337b3bb90495156042409b892d4f200"
  },
  {
    "relative_path": "current-execution-request.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/current-execution-request.json",
    "bytes": 10567,
    "sha256": "38323477b3385701cee1fd7bdfcaef4cc796aa876b9154666ed65826b4480938",
    "git_blob": "9dd27060d8985e236862bf9545926d4217f65690"
  },
  {
    "relative_path": "request-source-relation.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/request-source-relation.json",
    "bytes": 21775,
    "sha256": "fdb9fc893dceb92756428f0369017f6523dfbca999c5e666888fa5532728b272",
    "git_blob": "0c6d5d23b0275f66c5d8e29f8a5da7a1f4ff2289"
  },
  {
    "relative_path": "source-stage-start.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/source-stage-start.json",
    "bytes": 910,
    "sha256": "c198246b3feec6a0986b9fcea3a1bc3a286aa393e13badae5253c3d8d07629ae",
    "git_blob": "004b57990c6f2b63901941d7461ed3e243c724bf"
  },
  {
    "relative_path": "qualification-recovery-report.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/qualification-recovery-report.json",
    "bytes": 34231,
    "sha256": "0e5a4deec7e3e3a306520f928b4ac7bfa925c2ed27eb5b7e773cea0cc141829b",
    "git_blob": "df3d58593a744f9540797ac64f995ad1ac1dd88c"
  },
  {
    "relative_path": "qualification-binding.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/qualification-binding.json",
    "bytes": 7733,
    "sha256": "ce3d60568dbe31a5c828c9ba5a2f1ca4ccda1bee904cda4baf60a15538595f7e",
    "git_blob": "9d29cdf590055489723f5951a395c4f1f481308b"
  },
  {
    "relative_path": "source-ready.json",
    "path": "/tmp/heptakernel-hia-scalar-three-8180-01/source-ready.json",
    "bytes": 6268,
    "sha256": "9d23a9ceebfb0e8d44a220df94feaa61cbbf7d068be82a62a24f5a85d4974219",
    "git_blob": "b41f984262be2f45ec8d6bbd502a3f8bfe1d3780"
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
    need(literal_global(trees["fixture_once.py"], "PLANNED_CASES") == 12, "planned fixture case count")
    registrations = [x for x in ast.walk(trees["fixture_once.py"]) if isinstance(x, ast.Call)
                     and isinstance(x.func, ast.Name) and x.func.id in ("positive", "negative")]
    need(len(registrations) == 12 and sum(x.func.id == "positive" for x in registrations) == 8
         and sum(x.func.id == "negative" for x in registrations) == 4, "complete planned 8/4 registration")
    names = [ast.literal_eval(x.args[0]) for x in registrations]
    need(len(set(names)) == 12, "unique planned case names")
    source_map = json.loads(payload["source-inputs.json"])
    need(source_map["required_file_count"] == 15 and source_map["HIA_source_files"] == 3,
         "complete source map")
    for row in source_map["required_files"]:
        actual = payload[row["local_relative"]]
        for key, value in identity(actual).items():
            need(value == row[key], "source map bytes")
    request = json.loads(payload["current-execution-request.json"])
    need(request["requests"][1]["planned_HIA_compiler_calls"] == 4 and
         request["requests"][1]["argv"].count("HIA_LIBRARY_COMPILER=" + EXPECTED_TOOLS[-1]["path"]) == 1 and
         request["requests"][1]["argv"].count("HIA_LIBRARY_COMPONENTS=bit-scan,reciprocal") == 1,
         "exact selected request binding")
    core = json.loads(payload["repo/compatibility/hia-library-components.json"])
    supplement = json.loads(payload["repo/compatibility/hia-scalar-library-components.json"])
    need(len(core["components"]) == 10 and [r["id"] for r in supplement["components"]] ==
         ["generic-qualified", "bit-scan", "reciprocal"], "separate complete inventories")
    previous_manifest = json.loads(payload["baseline/generic-only-components.json"])
    need(previous_manifest["components"] == supplement["components"][:1],
         "whole original generic row preserved")
    need(core["compiler"] == supplement["compiler"], "same manifest compiler")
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
    future_streams = 8 * 1024 * 1024
    future_object = 2 * 1024 * 1024
    future_stdin = 2 * 65536
    future_compiler = ((810457 + 4095) // 4096) * 4096
    future_manifest = ((len(payload["repo/compatibility/hia-scalar-library-components.json"]) + 4095) // 4096) * 4096
    reports_and_pending = 4 * 1024 * 1024
    future_total = future_streams + future_object + future_stdin + future_compiler + future_manifest + reports_and_pending
    observer_and_headers = 1024 * 1024
    archive_copies = 6 * (base_allocated + future_total + observer_and_headers)
    needed = max(128 * 1024 * 1024, base_allocated + future_total + observer_and_headers + archive_copies + RESERVE)
    space = os.statvfs(ROOT)
    available = space.f_bavail * space.f_frsize
    need(available >= needed and space.f_favail >= 256, "complete physical capacity admission")
    after, after_directories = walk()
    need(after == before and after_directories == before_directories, "all staged inputs changed")
    tools_after = tool_rows()
    need(tools_after == tools_before, "five tools changed during preflight")
    report = {
        "schema": "hia-scalar-three-live-preflight-v1",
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
        "static_AST": ast_records, "planned_fixture": {"cases":12, "acceptances":8, "rejections":4},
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
            "planning_floor_bytes": 128 * 1024 * 1024, "required_available_bytes": needed,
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
