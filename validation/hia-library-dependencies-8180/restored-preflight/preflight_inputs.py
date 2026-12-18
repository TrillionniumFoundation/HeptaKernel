#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Prepare restored source copies and read identities; never load candidate code."""
from pathlib import Path
import ast
import hashlib
import json
import os
import stat
import sys

ROOT = Path("/tmp/heptakernel-hia-library-dependencies-8180-01")
PINNED = json.loads(r'''[{"path":"tools/build_hia_libraries.py","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/tools/build_hia_libraries.py","mode":384,"bytes":33005,"sha256":"1c1354ff1be04e17d2b07b18ac40249f0b8b4cd23765c60fa7d5c92ba63a34c3","git_blob":"f05bf5a2bccbce061ad0dbe4134c93f652534123"},{"path":"compatibility/hia-library-components.json","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/compatibility/hia-library-components.json","mode":384,"bytes":16096,"sha256":"453469ab1d41a9ab29f3fb90d6ceabc82275de6e4dee36a6c51369de1e66da36","git_blob":"6a12c5ef9abc3d19320e778c2a0409b688589f17"},{"path":"docs/build.md","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/docs/build.md","mode":384,"bytes":62812,"sha256":"254f8e15558512c285a93da34fe0f483e68dcd60f8edf43ad6bd2d86b2be6891","git_blob":"66295a0124293f5ad0a51fdea4bc2e369f636b9d"},{"path":"tools/hia_libraries.mk","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/tools/hia_libraries.mk","mode":384,"bytes":868,"sha256":"08bce92724757a4d33957533f49191ed37601a2547e5656ec7f427cff7c58580","git_blob":"e32278b6006bb5805ef80b2fb36bc47e80df30c9"},{"component":"bitmap-and","path":"src/linux_bitmap_and_inplace_words.hepta.in","bytes":7942,"sha256":"404ab526651838d5350e7ec1a7bc42299d4d5f766a03b7e4e56d98eac5d266ad","git_blob":"e462609f2e8eadbbfe43dd5d2a59b08f13d60e8e","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_bitmap_and_inplace_words.hepta.in","mode":384},{"component":"crc16","path":"src/linux_crc16.hepta.in","bytes":2509,"sha256":"64cb0525ace238d031a77b7ffda2900d8bd359d19ad4aa749f36d483452da6d2","git_blob":"43628d89bd87cff7e8ffb2952f02c82c25840e01","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_crc16.hepta.in","mode":384},{"component":"crc32","path":"src/linux_crc32.hepta.in","bytes":5377,"sha256":"3443d5c27a9be9cc9849014817e30c4b67a2f444fcdf210f0df612209a710879","git_blob":"903b326501883a108d1eceaa1b0b2057e3a6cd65","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_crc32.hepta.in","mode":384},{"component":"lcm","path":"src/linux_lcm.hepta.in","bytes":5039,"sha256":"3f45fa31bf11c277c1c39d67d811ab6b35689524c227b0299c4b2fcb87cfb8d2","git_blob":"d610dd8ee249b2b5f518012256dddf6c44e82e13","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_lcm.hepta.in","mode":384},{"component":"rational","path":"src/linux_rational_best_approximation.hepta.in","bytes":6658,"sha256":"54d853cbf0d334c9647e181126ba62e9f6e2857c3a0808753837fe08cdd9ab07","git_blob":"86e4e0be560bbb6692822db58837d0d1b20593d2","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_rational_best_approximation.hepta.in","mode":384},{"component":"bitrev","path":"src/linux_bitrev.hepta.in","bytes":4089,"sha256":"74eb78bf9c5b007357608e3d8815212ff6f5c52fc54e9a2a88227522fb472e38","git_blob":"8a0fc3ca2e3424d8fa436c41dce4eac5625d166e","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_bitrev.hepta.in","mode":384},{"component":"gcd","path":"src/linux_gcd.hepta.in","bytes":3669,"sha256":"c0b059d785cfc1add296372b3e4ea7bf28b380e701576074171e82559e2e547c","git_blob":"9836c7fd0bf6ccd48cb4071b5365da450f847d87","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_gcd.hepta.in","mode":384},{"component":"int-sqrt","path":"src/linux_int_sqrt.hepta.in","bytes":2877,"sha256":"fc43747fd637802644ba1d558110195a57a8bc4801dc27dce0d0cc7f554af14b","git_blob":"83a2b8935219c06c846d42b9895727f15c524522","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_int_sqrt.hepta.in","mode":384},{"component":"sw-hweight","path":"src/linux_sw_hweight.hepta.in","bytes":4691,"sha256":"051651e84a067ef546295e07ef6b11ef98ecd778b3b02fa86ce9abff9398f5df","git_blob":"2fc055f0af984da347679e5cfc4051e595670785","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_sw_hweight.hepta.in","mode":384},{"component":"ether-crc","path":"src/linux_ether_crc.hepta.in","bytes":773,"sha256":"d761527356891974b4b438f43e0b0139f8a154263b89ba964211003b10eb6c4b","git_blob":"f29cd2a3390b317ab1687897eb4db1b1b507eaea","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/repo/src/linux_ether_crc.hepta.in","mode":384},{"path":"validation/hia-library-dependencies-8180/fixture_once.py","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/fixture_once.py","mode":384,"bytes":23804,"sha256":"5ad71fa434f169d8554509398139ed33e1456b85698c38517caa8fb0eb96f2d5","git_blob":"2d5bd0de1684e3db94516813f909dbc1f5351f82"},{"path":"validation/hia-library-dependencies-8180/fixture-objects.json","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/fixture-objects.json","mode":384,"bytes":22353,"sha256":"13a7f6511647cb0034bde521d0e2de823b054709b57de172cef97df97f2c38db","git_blob":"43f605fbc4ae0b0d008b276a2aaf55f52aec9afd"},{"path":"validation/hia-library-dependencies-8180/legacy-manifest.json","target":"/tmp/heptakernel-hia-library-dependencies-8180-01/legacy-manifest.json","mode":384,"bytes":13321,"sha256":"662ec5f3fc8a9ce381331ce5c000a04b7985c2fe34e4891b2b060e45d448c59d","git_blob":"a69a294c10793c59bdd63e6cbf0e22ba8abe9053"},{"target":"/tmp/heptakernel-hia-library-dependencies-8180-01/source-inputs.json","mode":384,"bytes":7441,"sha256":"811dfe3177201e441b850a72c8336a1c270f82b298feb0651d4e63417ccfd366","git_blob":"1f668aff56b2b77aaf4de4a3695ba62ed6113151"},{"target":"/tmp/heptakernel-hia-library-dependencies-8180-01/source-ready.json","mode":384,"bytes":10673,"sha256":"e5199ce17242fcb237b251ad453958efd85bd6e15a4380a1c77f3f3ccea31b78","git_blob":"571d6767db01caea37899ad56150fb169669d92c"},{"target":"/tmp/heptakernel-hia-library-dependencies-8180-01/exact-execution-request.json","mode":384,"bytes":7195,"sha256":"f5db88a7affdbdf3e9ec728f4abc8c47c08dcdad1e253323069b72a6ab9c066e","git_blob":"b378379c715695b5c84f2ccf58e9503e1def9e14"},{"target":"/tmp/heptakernel-hia-library-dependencies-8180-01/source-stage-start.json","mode":384,"bytes":5201,"sha256":"4b95e3ef6d4acff6056bae7c4d6a81ddbb43aaab1122987f27a9317f35f927c9","git_blob":"cc6bc90baac542671f2e416e7cf225960b9acd50"}]''')
TOOLS = json.loads(r'''[{"bytes":6832784,"git_blob":"ee8afb83ea219b70c13b3ac69c4df11498b05fea","mode":493,"requested_path":"/usr/bin/python3.13","resolved_path":"/usr/bin/python3.13","role":"python","sha256":"889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9"},{"bytes":278448,"git_blob":"01f9a02f178d5c322576bbeb14f27d1ac7e978aa","mode":493,"requested_path":"/usr/bin/make","resolved_path":"/usr/bin/make","role":"make","sha256":"8a229baf64671988cfb5af43ba3070c6ce7214cf32bcf96155115559d1466fa7"},{"bytes":1298416,"git_blob":"f486ce392509734fbb14849290d2e397c380ff54","mode":493,"requested_path":"/usr/bin/bash","resolved_path":"/usr/bin/bash","role":"bash","sha256":"223fe8564b60636bc738b6178d3ba9a50ef7d791266b0efae6363bb716e4c47f"},{"bytes":129736,"git_blob":"965067be6aaf758adf88a3ff5539f41b25770579","mode":493,"requested_path":"/bin/sh","resolved_path":"/usr/bin/dash","role":"make_shell","sha256":"a6f559e00b69a4aa4d8cb607be18d9386c5aee55c509e2c075549dcf00e00fc7"},{"bytes":810457,"git_blob":"56a78bd57f33313b8ecbec3a87cf10794940956f","mode":384,"requested_path":"/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler","resolved_path":"/workspace/scratch/8180d1087e74/views3-local-original-02/complete-inputs/restored/ordinary/compiler","role":"original_compiler","sha256":"58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"}]''')
MAX_FILE = 32 * 1024 ** 2
REPORT = ROOT / "restored-preflight-report.json"


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}


def read_regular(path):
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and not path.is_symlink(), "regular file required")
    need(before.st_size <= MAX_FILE, "file read limit")
    fields = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mode, s.st_mtime_ns, s.st_ctime_ns)
    with path.open("rb") as stream:
        need(fields(os.fstat(stream.fileno())) == fields(before), "file changed at open")
        raw = stream.read(MAX_FILE + 1)
        after_fd = os.fstat(stream.fileno())
    after = path.lstat()
    need(len(raw) <= MAX_FILE and fields(before) == fields(after_fd) == fields(after),
         "file changed while reading")
    return raw, {"path": str(path), "mode": stat.S_IMODE(before.st_mode),
                 "allocated_bytes": before.st_blocks * 512, **identity(raw)}


def save(report):
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    need(len(raw) <= 256 * 1024, "preflight report limit")
    temporary = ROOT / "restored-preflight-report.json.pending"
    with temporary.open("xb") as stream:
        stream.write(raw)
    os.replace(temporary, REPORT)


def main():
    os.umask(0o077)
    need(ROOT.is_dir() and ROOT.resolve(strict=True) == ROOT and not ROOT.is_symlink(), "exact task root")
    need(not REPORT.exists() and not REPORT.is_symlink(), "one new preflight report only")
    own = Path(__file__).resolve(strict=True)
    need(own == ROOT / "preflight_inputs.py", "exact method path")
    expected_paths = {Path(row["target"]) for row in PINNED} | {own}
    seen_files, directories = set(), [ROOT]
    for path in ROOT.rglob("*"):
        need(not path.is_symlink(), "no symlink in restored task")
        if path.is_dir():
            directories.append(path)
        else:
            need(path.is_file(), "only regular task files")
            seen_files.add(path)
    need(seen_files == expected_paths, "complete restored file inventory")
    for path in directories:
        path.chmod(0o700)
    for path in expected_paths:
        need(path.resolve(strict=True) == path and path.is_relative_to(ROOT), "contained restored file")
        path.chmod(0o600)
    report = {"schema": "heptakernel.hia-library-dependency-restored-preflight.v1",
              "status": "STARTED", "task_root": str(ROOT), "restored_copies": True,
              "observer_python_invocations": 1,
              "old_execution_scenes_reconstructed": False, "inputs": [], "tools": [],
              "static_AST": [], "candidate_Python_executions": 0,
              "HIA_compiler_calls": 0, "GCC_calls": 0, "linker_calls": 0,
              "native_entries": 0, "guest_entries": 0}
    snapshots = {}
    try:
        save(report)
        for expected in PINNED:
            path = Path(expected["target"])
            raw, record = read_regular(path)
            need(all(record[k] == expected[k] for k in ("bytes", "sha256", "git_blob")),
                 "restored source identity: " + str(path))
            need(record["mode"] == expected["mode"] == 0o600, "restored source mode")
            report["inputs"].append(record)
            snapshots[path] = (raw, record)
        own_raw, own_record = read_regular(own)
        report["method"] = own_record
        snapshots[own] = (own_raw, own_record)
        for expected in TOOLS:
            path = Path(expected["requested_path"])
            real = path.resolve(strict=True)
            need(str(real) == expected["resolved_path"], "tool resolved path")
            raw, record = read_regular(real)
            need(all(record[k] == expected[k] for k in ("bytes", "sha256", "git_blob", "mode")),
                 "host tool identity: " + expected["role"])
            row = {"role": expected["role"], "requested_path": str(path), **record}
            report["tools"].append(row)
            snapshots[real] = (raw, record)
        need(sys.platform == "linux" and os.uname().machine == "x86_64", "host ABI")
        for label, path in (("builder", ROOT / "repo/tools/build_hia_libraries.py"),
                            ("fixture", ROOT / "fixture_once.py")):
            raw = snapshots[path][0]
            tree = ast.parse(raw.decode("utf-8"), filename=str(path))
            report["static_AST"].append({"name": label, "file": str(path),
                "top_level_functions": [node.name for node in tree.body if isinstance(node, ast.FunctionDef)],
                "node_count": sum(1 for _ in ast.walk(tree)),
                "source_parsed_only": True, "candidate_imported_or_executed": False})
        outputs = [ROOT / "fixture-output-01", ROOT / "ordinary-output-01"]
        need(all(not path.exists() and not path.is_symlink() for path in outputs), "fresh future outputs")
        report["absent_future_output_directories"] = [str(path) for path in outputs]
        physical_files = report["inputs"] + [own_record]
        allocated_files = sum(row["allocated_bytes"] for row in physical_files)
        allocated_directories = sum(path.stat().st_blocks * 512 for path in directories)
        retained_streams = 6 * 2 * 1024 ** 2
        retained_objects = 3 * 1024 ** 2
        retained_stdin = 3 * 65536
        compiler_copy = ((810457 + 4095) // 4096) * 4096
        manifest_copy = ((16096 + 4095) // 4096) * 4096
        reports_and_pending = 4 * 1024 ** 2
        future_outputs = retained_streams + retained_objects + retained_stdin + compiler_copy + manifest_copy + reports_and_pending
        observation_and_headers = 1024 ** 2
        original_physical = allocated_files + allocated_directories
        archive_copies = 4 * (original_physical + future_outputs + observation_and_headers)
        reserve = 10 * 1024 ** 2
        required = max(80 * 1024 ** 2, original_physical + future_outputs + archive_copies + observation_and_headers + reserve)
        fs = os.statvfs(ROOT)
        available = fs.f_bavail * fs.f_frsize
        need(available >= required, "full physical retention budget and reserve")
        report["physical_budget"] = {
            "preexisting_regular_files": len(physical_files), "directories": len(directories),
            "regular_file_allocated_bytes": allocated_files,
            "directory_allocated_bytes": allocated_directories,
            "logical_input_bytes": sum(row["bytes"] for row in physical_files),
            "future_stream_cap_bytes": retained_streams, "future_object_cap_bytes": retained_objects,
            "future_exact_stdin_cap_bytes": retained_stdin, "future_compiler_copy_bytes": compiler_copy,
            "future_manifest_copy_bytes": manifest_copy, "reports_and_pending_cap_bytes": reports_and_pending,
            "future_output_total_bytes": future_outputs, "four_archive_copy_bound_bytes": archive_copies,
            "observation_and_archive_headers_bytes": observation_and_headers,
            "extra_reserve_bytes": reserve, "required_available_bytes": required,
            "observed_available_bytes": available, "observed_free_inodes": fs.f_favail,
            "scope": "Complete observed input allocation plus bounded future outputs, four full-size archive copies, observer/header allowance and reserve. This is a conservative capacity check, not a quota."}
        report["directories"] = [{"path": str(path), "mode": stat.S_IMODE(path.stat().st_mode),
                                  "allocated_bytes": path.stat().st_blocks * 512}
                                 for path in sorted(directories)]
        for path, (before_raw, before_record) in snapshots.items():
            after_raw, after_record = read_regular(path)
            need(after_raw == before_raw and after_record == before_record, "full input/tool post-identity")
        for expected in TOOLS:
            need(str(Path(expected["requested_path"]).resolve(strict=True)) == expected["resolved_path"],
                 "tool requested path changed")
        report.update(status="RESTORED_PREFLIGHT_PASS_NO_CANDIDATE_EXECUTION",
                      all_source_and_tool_bytes_and_modes_unchanged=True,
                      static_AST_parses=2, actual_candidate_imports=0,
                      runtime_scope="Current primary executables and make shell are pinned. No hermetic host SDK is claimed.")
    except BaseException as exc:
        report.update(status="FAIL", first_error={"type": type(exc).__name__, "message": str(exc)})
    save(report)
    print(json.dumps({"status": report["status"], "report": str(REPORT),
                      "report_identity": identity(REPORT.read_bytes()),
                      "candidate_Python_executions": 0, "HIA_compiler_calls": 0}, sort_keys=True))
    return 0 if report["status"] == "RESTORED_PREFLIGHT_PASS_NO_CANDIDATE_EXECUTION" else 1


if __name__ == "__main__":
    raise SystemExit(main())
