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

ROOT = Path("/tmp/heptakernel-hia-scalar-library-8180-01")
EXPECTED = json.loads(r'''[
  {
    "relative_path": "repo/tools/build_hia_libraries.py",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/tools/build_hia_libraries.py",
    "bytes": 33005,
    "sha256": "1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3",
    "git_blob": "f05bf5a2bccbce061ad0dbe4134c93f652534123"
  },
  {
    "relative_path": "repo/tools/hia_libraries.mk",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/tools/hia_libraries.mk",
    "bytes": 1101,
    "sha256": "91753b2da3bc278b5d1dde17bc829250787127f5f59fbf86845db386f485ce23",
    "git_blob": "d5bbbb7b3619bfadfee3f40882c480539c10c913"
  },
  {
    "relative_path": "repo/compatibility/hia-library-components.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/compatibility/hia-library-components.json",
    "bytes": 16096,
    "sha256": "453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36",
    "git_blob": "6a12c5ef9abc3d19320e778c2a0409b688589f17"
  },
  {
    "relative_path": "repo/compatibility/hia-scalar-library-components.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/compatibility/hia-scalar-library-components.json",
    "bytes": 2584,
    "sha256": "4aeb2dbfe9fef4558e7656bd3a06ebad4ed693ba0528632f7f071b7b4a790113",
    "git_blob": "63eb73eda9482971dfdf41d4fbb8ce8306006430"
  },
  {
    "relative_path": "repo/docs/build.md",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/docs/build.md",
    "bytes": 64913,
    "sha256": "2422183a9d6e16f5faeacbd2b3795ea26185ce6d4415f55217a0d4ddd7e80cf6",
    "git_blob": "84c9c79ce3b1cb217b494d400647a6a9e5f096ff"
  },
  {
    "relative_path": "repo/compatibility/linux-generic-mul-add-div-abi.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/compatibility/linux-generic-mul-add-div-abi.json",
    "bytes": 7964,
    "sha256": "304376b99bd248273311418149abff0a78ee81bb787a43e53883048241eed6d2",
    "git_blob": "5f0e2a1f368cbb8c70abbb402c6afb02c381991a"
  },
  {
    "relative_path": "repo/src/linux_bitmap_and_inplace_words.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_bitmap_and_inplace_words.hepta.in",
    "bytes": 7942,
    "sha256": "404ab526651838d5350e7ec1a7bc42299d4d5f766a03b7e4e56d98eac5d266ad",
    "git_blob": "e462609f2e8eadbbfe43dd5d2a59b08f13d60e8e"
  },
  {
    "relative_path": "repo/src/linux_crc16.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_crc16.hepta.in",
    "bytes": 2509,
    "sha256": "64cb0525ace238d031a77b7ffda2900d8bd359d19ad4aa749f36d483452da6d2",
    "git_blob": "43628d89bd87cff7e8ffb2952f02c82c25840e01"
  },
  {
    "relative_path": "repo/src/linux_crc32.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_crc32.hepta.in",
    "bytes": 5377,
    "sha256": "3443d5c27a9be9cc9849014817e30c4b67a2f444fcdf210f0df612209a710879",
    "git_blob": "903b326501883a108d1eceaa1b0b2057e3a6cd65"
  },
  {
    "relative_path": "repo/src/linux_lcm.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_lcm.hepta.in",
    "bytes": 5039,
    "sha256": "3f45fa31bf11c277c1c39d67d811ab6b35689524c227b0299c4b2fcb87cfb8d2",
    "git_blob": "d610dd8ee249b2b5f518012256dddf6c44e82e13"
  },
  {
    "relative_path": "repo/src/linux_rational_best_approximation.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_rational_best_approximation.hepta.in",
    "bytes": 6658,
    "sha256": "54d853cbf0d334c9647e181126ba62e9f6e2857c3a0808753837fe08cdd9ab07",
    "git_blob": "86e4e0be560bbb6692822db58837d0d1b20593d2"
  },
  {
    "relative_path": "repo/src/linux_bitrev.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_bitrev.hepta.in",
    "bytes": 4089,
    "sha256": "74eb78bf9c5b007357608e3d8815212ff6f5c52fc54e9a2a88227522fb472e38",
    "git_blob": "8a0fc3ca2e3424d8fa436c41dce4eac5625d166e"
  },
  {
    "relative_path": "repo/src/linux_gcd.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_gcd.hepta.in",
    "bytes": 3669,
    "sha256": "c0b059d785cfc1add296372b3e4ea7bf28b380e701576074171e82559e2e547c",
    "git_blob": "9836c7fd0bf6ccd48cb4071b5365da450f847d87"
  },
  {
    "relative_path": "repo/src/linux_int_sqrt.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_int_sqrt.hepta.in",
    "bytes": 2877,
    "sha256": "fc43747fd637802644ba1d558110195a57a8bc4801dc27dce0d0cc7f554af14b",
    "git_blob": "83a2b8935219c06c846d42b9895727f15c524522"
  },
  {
    "relative_path": "repo/src/linux_sw_hweight.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_sw_hweight.hepta.in",
    "bytes": 4691,
    "sha256": "051651e84a067ef546295e07ef6b11ef98ecd778b3b02fa86ce9abff9398f5df",
    "git_blob": "2fc055f0af984da347679e5cfc4051e595670785"
  },
  {
    "relative_path": "repo/src/linux_ether_crc.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_ether_crc.hepta.in",
    "bytes": 773,
    "sha256": "d761527356891974b4b438f43e0b0139f8a154263b89ba964211003b10eb6c4b",
    "git_blob": "f29cd2a3390b317ab1687897eb4db1b1b507eaea"
  },
  {
    "relative_path": "repo/src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/repo/src/linux_generic_mul_u64_add_u64_div_u64.hepta.in",
    "bytes": 4303,
    "sha256": "e76ee12a4178c4ae71a00db8f0efb87e9ed5ed7acb2b1094bc4c8f765729e326",
    "git_blob": "40d056270374ff1eadb3d8c08ffea7101d7bfa60"
  },
  {
    "relative_path": "fixture_once.py",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/fixture_once.py",
    "bytes": 19097,
    "sha256": "92cb649bb057d333ba9e7e554c642a7f7e2af7f2b8a41ec2a63d5b6c99a1d804",
    "git_blob": "55b8b383842c414131706fcc67bc260c343fc52f"
  },
  {
    "relative_path": "generic-mul-add-div.o.b64",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/generic-mul-add-div.o.b64",
    "bytes": 5689,
    "sha256": "e30e22b791d81959ee636a42fc92d4740d130023c8bb84fda94dc74f8125c0b2",
    "git_blob": "d9431ae485fbe390d0455149f264751cd1770c35"
  },
  {
    "relative_path": "source-ready.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/source-ready.json",
    "bytes": 4880,
    "sha256": "01ba3b7ac5acb5331125d83e67d5c5c84ebba1e3db95165e11e789f23f19f258",
    "git_blob": "f5a26e77236c6a4728376aa89847fb1870019b01"
  },
  {
    "relative_path": "source-inputs.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/source-inputs.json",
    "bytes": 9071,
    "sha256": "1f127f7e0c24318800d0c2e9dc9ecadd28b103647b158c55486e5825796b07f8",
    "git_blob": "16115bd89d9f1cc785f26e8819a8e7f3c62ed607"
  },
  {
    "relative_path": "exact-execution-request.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/exact-execution-request.json",
    "bytes": 7711,
    "sha256": "8475085a5d9138ba12f267e7f68a6d622eb9e2ca42948bb80662dee6e1bcce9b",
    "git_blob": "096c2d556a0a59b71fed52fdda09192ad3f1311b"
  },
  {
    "relative_path": "source-stage-start.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/source-stage-start.json",
    "bytes": 1095,
    "sha256": "9853467d3e62629451a8926b6b8b2bfa462158a46efd649aac340ce4d1b07b95",
    "git_blob": "60d78fc877494eb2dd40791d6a70554289ee4259"
  },
  {
    "relative_path": "current-execution-request.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/current-execution-request.json",
    "bytes": 9079,
    "sha256": "7e1688b45492ab702d32004b06aad4385543a3fc62d7b504dbeba4108fc067ae",
    "git_blob": "60d530547743db7b5260e5a4100e55f857f8442c"
  },
  {
    "relative_path": "request-path-relation.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/request-path-relation.json",
    "bytes": 10721,
    "sha256": "19b1ce84bc3b63fcea321c1b1eac4f1a30019b5d5ad010f6491d430d44a39033",
    "git_blob": "db8047773256e634d7fbeace62dc2adc885b128f"
  },
  {
    "relative_path": "qualification-recovery-report.json",
    "path": "/tmp/heptakernel-hia-scalar-library-8180-01/qualification-recovery-report.json",
    "bytes": 34231,
    "sha256": "0e5a4deec7e3e3a306520f928b4ac7bfa925c2ed27eb5b7e773cea0cc141829b",
    "git_blob": "df3d58593a744f9540797ac64f995ad1ac1dd88c"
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
    need(literal_global(trees["fixture_once.py"], "PLANNED_CASES") == 20, "planned fixture case count")
    registrations = [x for x in ast.walk(trees["fixture_once.py"]) if isinstance(x, ast.Call)
                     and isinstance(x.func, ast.Name) and x.func.id in ("positive", "negative")]
    need(len(registrations) == 20 and sum(x.func.id == "positive" for x in registrations) == 11
         and sum(x.func.id == "negative" for x in registrations) == 9, "complete planned 11/9 registration")
    names = [ast.literal_eval(x.args[0]) for x in registrations]
    need(len(set(names)) == 20, "unique planned case names")
    source_map = json.loads(payload["source-inputs.json"])
    need(source_map["required_file_count"] == 19 and source_map["HIA_source_files"] == 11,
         "complete source map")
    for row in source_map["required_files"]:
        actual = payload[row["local_relative"]]
        for key, value in identity(actual).items():
            need(value == row[key], "source map bytes")
    request = json.loads(payload["current-execution-request.json"])
    need(request["requests"][1]["planned_HIA_compiler_calls"] == 2 and
         request["requests"][1]["argv"].count("HIA_LIBRARY_COMPILER=" + EXPECTED_TOOLS[-1]["path"]) == 1 and
         request["requests"][1]["argv"].count("HIA_LIBRARY_COMPONENTS=generic-qualified") == 1,
         "exact selected request binding")
    core = json.loads(payload["repo/compatibility/hia-library-components.json"])
    supplement = json.loads(payload["repo/compatibility/hia-scalar-library-components.json"])
    need(len(core["components"]) == 10 and [r["id"] for r in supplement["components"]] == ["generic-qualified"],
         "separate complete inventories")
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
    future_streams = 4 * 1024 * 1024
    future_object = 1024 * 1024
    future_stdin = 65536
    future_compiler = ((810457 + 4095) // 4096) * 4096
    future_manifest = 4096
    reports_and_pending = 4 * 1024 * 1024
    future_total = future_streams + future_object + future_stdin + future_compiler + future_manifest + reports_and_pending
    observer_and_headers = 1024 * 1024
    archive_copies = 4 * (base_allocated + future_total + observer_and_headers)
    needed = max(80 * 1024 * 1024, base_allocated + future_total + observer_and_headers + archive_copies + RESERVE)
    space = os.statvfs(ROOT)
    available = space.f_bavail * space.f_frsize
    need(available >= needed and space.f_favail >= 256, "complete physical capacity admission")
    after, after_directories = walk()
    need(after == before and after_directories == before_directories, "all staged inputs changed")
    tools_after = tool_rows()
    need(tools_after == tools_before, "five tools changed during preflight")
    report = {
        "schema": "hia-scalar-library-live-preflight-v1",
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
        "static_AST": ast_records, "planned_fixture": {"cases":20, "acceptances":11, "rejections":9},
        "fresh_output_paths": [str(p) for p in future_outputs],
        "current_request": identity(payload["current-execution-request.json"]),
        "request_relation": identity(payload["request-path-relation.json"]),
        "physical_budget": {
            "observed_input_files": len(before_rows), "observed_directories": len(before_directories),
            "logical_input_bytes": sum(r["bytes"] for r in before_rows),
            "file_allocated_bytes": file_allocated, "directory_allocated_bytes": directory_allocated,
            "future_stream_cap_bytes": future_streams, "future_object_cap_bytes": future_object,
            "future_exact_stdin_cap_bytes": future_stdin, "future_compiler_copy_bytes": future_compiler,
            "future_manifest_copy_bytes": future_manifest, "reports_and_pending_cap_bytes": reports_and_pending,
            "future_output_total_bytes": future_total, "observer_and_archive_headers_bytes": observer_and_headers,
            "four_archive_copy_bound_bytes": archive_copies, "extra_reserve_bytes": RESERVE,
            "planning_floor_bytes": 80 * 1024 * 1024, "required_available_bytes": needed,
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
