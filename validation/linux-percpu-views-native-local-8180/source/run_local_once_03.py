#!/usr/bin/env python3
# Local one-shot execution authorized separately from the future GitHub CI.
# Frozen harness, fixture/reader and original HIA objects are never edited.
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import resource
import re
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback

ROOT = Path("/workspace/scratch/8180d1087e74/percpu-native-work")
OUT = ROOT / "local-native-03"
RUN = OUT / "run"
CAP_FILE = 64 * 1024 * 1024
CAP_TOTAL = 128 * 1024 * 1024
FLAGS = ["-std=c11", "-m64", "-O2", "-fno-builtin", "-fno-lto", "-mno-popcnt",
         "-Wall", "-Wextra", "-Werror", "-fno-pie", "-no-pie", "-save-temps=obj",
         "-v", "-Wl,-z,noexecstack"]
PINS = {
    "harness.c": (ROOT / "source/harness-pcnv.c", "91e972f9205dc07b801efa4ff737fc8797694e9e"),
    "review_native.py": (ROOT / "source/review_native.py", "d44303e18cab2825f6e8114bb13b15347cb743dc"),
    "contract.json": (ROOT / "contract-pcnv.json", "0f8d77a7e3d6d66934fad619a9feb79f57de3dc5"),
    "abi-byte-confirmation.json": (ROOT / "evidence/abi-byte-confirmation.json", "b0ec311309188c3c600912db4c8e9c707e7881b6"),
    "independent-source-review.json": (ROOT / "evidence/independent-source-review.json", "ed98ad472426c6589eb4b47d0cb5631f48318d8b"),
    "private-identifier-correction.json": (ROOT / "evidence/private-identifier-correction.json", "f1e5032ebe6a2e6691423cec4603d03c40998231"),
}
LABELS = ["gcc-version", "gcc-target", "native-build", "native-ABI"]
commands = []
expected = {}
ledger_raw = bytearray()
deadline = time.monotonic() + 600

def need(value, message):
    if not value:
        raise RuntimeError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}

def serialized(value):
    return (json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")

def read(path, cap=CAP_FILE):
    row = path.lstat()
    need(stat.S_ISREG(row.st_mode) and 0 <= row.st_size <= cap, "bounded regular file: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    need(len(raw) == row.st_size and
         (row.st_dev, row.st_ino, row.st_size, row.st_mtime_ns, row.st_ctime_ns, row.st_mode) ==
         (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns, after.st_mode),
         "stable complete file read: " + str(path))
    return raw

def save(path, raw, mode=0o600):
    need(type(raw) is bytes and len(raw) <= CAP_FILE, "bounded complete raw write")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(mode)
    need(read(path) == raw, "complete write readback")
    return identity(raw)

def retain(relative, raw, mode=0o600):
    value = save(RUN / relative, raw, mode)
    expected[relative] = {**value, "mode": mode}
    return value

def inventory():
    result = {}
    for path in sorted(RUN.rglob("*")):
        info = path.lstat()
        need(stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), "only regular files/directories")
        if stat.S_ISREG(info.st_mode):
            result[path.relative_to(RUN).as_posix()] = {
                **identity(read(path)), "mode": stat.S_IMODE(info.st_mode)}
    need(len(result) <= 96 and sum(row["bytes"] for row in result.values()) <= CAP_TOTAL,
         "unchanged 96-member and 128MiB data caps")
    return result

def measured_file(path):
    requested = Path(path)
    canonical = requested.resolve(strict=True)
    raw = read(canonical, 256 * 1024 * 1024)
    s = canonical.stat()
    return {"requested_path": str(requested), "canonical_path": str(canonical),
            **identity(raw), "mode": stat.S_IMODE(s.st_mode),
            "version": [s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns]}

def environment_snapshot():
    names = ["/usr/bin/gcc", "/usr/bin/ld", "/usr/bin/as", "/usr/bin/objdump", sys.executable,
             "/usr/libexec/gcc/x86_64-linux-gnu/14/cc1",
             "/usr/libexec/gcc/x86_64-linux-gnu/14/collect2",
             "/usr/lib/gcc/x86_64-linux-gnu/14/libgcc.a",
             "/usr/lib/gcc/x86_64-linux-gnu/14/libgcc_s.so",
             "/usr/lib/gcc/x86_64-linux-gnu/14/crtbegin.o",
             "/usr/lib/gcc/x86_64-linux-gnu/14/crtend.o",
             "/usr/lib/x86_64-linux-gnu/crt1.o", "/usr/lib/x86_64-linux-gnu/crti.o",
             "/usr/lib/x86_64-linux-gnu/crtn.o", "/usr/lib/x86_64-linux-gnu/libc.so",
             "/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib64/ld-linux-x86-64.so.2"]
    tools = {name: measured_file(name) for name in names if Path(name).exists()}
    configs = {name: identity(read(Path(name).resolve(strict=True))) for name in
               ("/etc/os-release", "/etc/debian_version", "/var/lib/dpkg/status")
               if Path(name).exists()}
    return {"schema": "heptakernel.percpu-views-local-native-environment.v1",
            "uname": list(os.uname()), "Python": sys.version, "Python_executable": sys.executable,
            "Python_isolated": sys.flags.isolated, "Python_no_site": sys.flags.no_site,
            "Python_no_bytecode": sys.flags.dont_write_bytecode,
            "libc_confstr": os.confstr("CS_GNU_LIBC_VERSION"), "tools": tools, "configs": configs,
            "actual_dynamic_loader_selection_proven": False,
            "whole_OS_inventory_claimed": False, "same_as_GitHub_environment_claimed": False}

def ledger(value):
    raw = (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()
    with (RUN / "invocations.jsonl").open("ab") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    ledger_raw.extend(raw)
    need(read(RUN / "invocations.jsonl") == bytes(ledger_raw), "entire growing invocation ledger")
    expected["invocations.jsonl"] = {**identity(bytes(ledger_raw)), "mode": 0o600}

def command(label, argv, cwd, memory, seconds):
    need(len(commands) < 4 and label == LABELS[len(commands)], "fixed four direct invocations once")
    tool = measured_file(argv[0])
    effective = min(seconds, deadline - time.monotonic())
    need(effective > 0, "finite local deadline")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C", "TZ": "UTC",
           "TMPDIR": str(RUN / "scratch")}
    row = {"ordinal": len(commands), "label": label, "argv": argv, "cwd": str(cwd),
           "environment": env, "timeout_seconds": seconds, "effective_timeout_seconds": effective,
           "address_space_bytes": memory, "per_file_bytes": CAP_FILE, "start_new_session": True,
           "executable_before": tool, "started_UTC": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "spawn_attempts": 0, "process_starts": 0}
    commands.append(row)
    ledger({"event": "start", "command": row.copy(), "process_not_started_yet": True})
    out, err = RUN / ("streams/" + label + ".stdout"), RUN / ("streams/" + label + ".stderr")
    process, problem = None, None
    started = time.monotonic()
    def limits():
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
        resource.setrlimit(resource.RLIMIT_FSIZE, (CAP_FILE, CAP_FILE))
        resource.setrlimit(resource.RLIMIT_CPU, (seconds + 1, seconds + 1))
    try:
        with out.open("xb") as stdout, err.open("xb") as stderr:
            row["spawn_attempts"] = 1
            process = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                stdout=stdout, stderr=stderr, close_fds=True, start_new_session=True, preexec_fn=limits)
            row["process_starts"] = 1
            row["pid"] = process.pid
            process.wait(timeout=effective)
    except BaseException as error:
        problem = error
    finally:
        clean = []
        if process is not None:
            try:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=10)
            except BaseException as error:
                clean.append({"type": type(error).__name__, "message": str(error)})
                if problem is None:
                    problem = error
        row.update({"exit_code": process.returncode if process is not None else None,
                    "elapsed_seconds": round(time.monotonic() - started, 9), "cleanup_errors": clean})
        for key, path in (("stdout", out), ("stderr", err)):
            if path.exists():
                raw = read(path)
                row[key] = identity(raw)
                expected[path.relative_to(RUN).as_posix()] = {
                    **identity(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
        try:
            row["executable_after"] = measured_file(argv[0])
            need(row["executable_after"] == tool, "complete executable unchanged across invocation")
        except BaseException as error:
            if problem is None:
                problem = error
        if problem is not None:
            row["error"] = {"type": type(problem).__name__, "message": str(problem)}
        ledger({"event": "result", "command": row})
    if problem is not None:
        raise problem
    need(row["exit_code"] == 0, "original process returned nonzero: " + label)
    return read(out), read(err), row

def archive_original():
    members = inventory()
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", filename="", mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, wanted in members.items():
                raw = read(RUN / name)
                need(identity(raw) == {k: wanted[k] for k in ("bytes", "sha256", "git_blob")},
                     "archive source remains original")
                info = tarfile.TarInfo(name)
                info.size, info.mode, info.mtime = len(raw), wanted["mode"], 0
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                tar.addfile(info, io.BytesIO(raw))
    raw = buffer.getvalue()
    need(len(raw) <= CAP_FILE, "whole compressed archive cap")
    uncompressed = gzip.decompress(raw)
    need(len(uncompressed) <= CAP_TOTAL, "whole tar cap")
    verified = {}
    with tarfile.open(fileobj=io.BytesIO(uncompressed), mode="r:") as tar:
        for member in tar.getmembers():
            need(member.isfile() and member.name in members and member.name not in verified,
                 "exact regular unique archive members")
            stream = tar.extractfile(member)
            body = stream.read()
            verified[member.name] = {**identity(body), "mode": member.mode}
            need(body == read(RUN / member.name), "whole original archive member bytes")
    need(verified == members, "all original artifact bytes and modes")
    archive_id = save(OUT / "evidence.tar.gz", raw)
    manifest = {"schema": "heptakernel.percpu-views-local-native-archive.v1",
                "archive": archive_id, "gzip_uncompressed": identity(uncompressed),
                "members": members, "all_members_full_byte_readback": True,
                "all_modes_preserved": True, "source_and_object_recompiled": False}
    manifest_raw = serialized(manifest)
    save(OUT / "archive-manifest.json", manifest_raw)
    total = sum(v["bytes"] for v in members.values()) + len(raw) + len(manifest_raw)
    need(total <= CAP_TOTAL, "entire local data+archive+manifest remains under128MiB")
    return archive_id, identity(manifest_raw), len(members), total

def main():
    os.umask(0o077)
    need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode,
         "original isolated Python -I -S -B")
    need(platform.machine() == "x86_64" and sys.platform == "linux", "Linux x86-64 LP64 local execution")
    need(not OUT.exists(), "exclusive once-only output root")
    OUT.mkdir(mode=0o700)
    RUN.mkdir(mode=0o700)
    for name in ("inputs", "objects", "streams", "scratch", "native/src", "native/products", "observations", "environment"):
        (RUN / name).mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        saved = {}
        for name, (path, blob) in PINS.items():
            raw = read(path)
            need(identity(raw)["git_blob"] == blob, "frozen full source identity: " + name)
            retain("inputs/" + name, raw)
            saved[name] = raw
        retain("inputs/local-observer.py", read(Path(__file__)))
        transport_raw = read(ROOT / "original-object-transport.json")
        retain("inputs/original-object-transport.json", transport_raw)
        contract = json.loads(saved["contract.json"])
        peer = json.loads(saved["independent-source-review.json"])
        need(peer["status"] == "STATIC_SOURCE_REVIEW_PASS" and peer["blocking_findings"] == [],
             "real independent baseline source peer")
        revision = json.loads(saved["private-identifier-correction.json"])
        need(revision["complete_after"].encode() == saved["harness.c"]
             and revision["baseline"]["git_blob"] == peer["harness"]["git_blob"],
             "exact correction applies to the independently reviewed baseline")
        reversed_source = revision["complete_after"]
        for item in reversed(revision["word_boundary_replacements"]):
            pattern = r"\b" + item["replacement"] + r"\b"
            need(len(re.findall(pattern, reversed_source)) == item["count"], "exact private rename count")
            reversed_source = re.sub(pattern, item["old"], reversed_source)
        need(reversed_source == revision["complete_before"], "whole inverse restores reviewed original harness")
        transport = json.loads(transport_raw)
        need(transport["commit"] == contract["reference_commit"], "exact immutable source commit")
        objects = {}
        for target in contract["original_objects"]:
            role, wanted = target["role"], target["object"]
            packet = transport["objects"][role]
            need(packet["encoding"] == "base64" and packet["sha"] == wanted["git_blob"], "actual binary Git transport")
            raw = base64.b64decode("".join(packet["content"].split()), validate=True)
            need(identity(raw) == {key: wanted[key] for key in ("bytes", "sha256", "git_blob")},
                 "all original object bytes independently checked")
            retain("objects/" + role + ".o", raw)
            objects[role] = raw
        retain("invocations.jsonl", b"")
        for name in ("/etc/os-release", "/etc/debian_version", "/var/lib/dpkg/status"):
            if Path(name).exists():
                retain("environment/" + Path(name).name + ".raw", read(Path(name).resolve(strict=True)))
        before = environment_snapshot()
        retain("environment/before.json", serialized(before))
        namespace = {"__name__": "frozen_percpu_native_data_reader", "__file__": str(RUN / "inputs/review_native.py")}
        exec(compile(saved["review_native.py"], str(RUN / "inputs/review_native.py"), "exec"), namespace)
        fixture, fixture_description = namespace["build_fixture"]()
        need(json.loads(fixture_description)["record_count"] == 14784, "entire frozen finite recipe")
        retain("native/fixtures.bin", fixture)
        retain("native/fixture-inventory.json", fixture_description)
        retain("native/src/harness.c", saved["harness.c"])
        out, err, _ = command("gcc-version", ["/usr/bin/gcc", "--version"], RUN, 2 * 1024**3, 10)
        need(err == b"" and b"gcc" in out.lower(), "complete GCC version receipt")
        out, err, _ = command("gcc-target", ["/usr/bin/gcc", "-dumpmachine"], RUN, 2 * 1024**3, 10)
        need(err == b"" and out == b"x86_64-linux-gnu\n", "actual x86-64 GNU target")
        products = RUN / "native/products"
        binary = products / "percpu-views-ABI"
        argv = ["/usr/bin/gcc", *FLAGS, str(RUN / "native/src/harness.c"),
                *[str(RUN / "objects" / (role + ".o")) for role in ("read", "add", "sum", "compare")],
                "-o", str(binary)]
        out, err, build = command("native-build", argv, products, 2 * 1024**3, 120)
        need(out == b"" and err != b"", "complete original GCC verbose build streams")
        produced = {}
        for path in sorted(products.iterdir()):
            produced[path.name] = {**identity(read(path)), "mode": stat.S_IMODE(path.stat().st_mode)}
            expected[path.relative_to(RUN).as_posix()] = produced[path.name]
        need(len(produced) == 4 and produced[binary.name]["mode"] == 0o700
             and sorted(Path(name).suffix for name in produced if name != binary.name) == [".i", ".o", ".s"],
             "one executable and all three exact C intermediate products")
        need(all(read(RUN / "objects" / (role + ".o")) == raw for role, raw in objects.items()),
             "four original HIA objects unchanged after C link")
        out, err, native = command("native-ABI", [str(binary), str(RUN / "native/fixtures.bin")],
                                   products, 256 * 1024**2, 120)
        need(read(RUN / "native/fixtures.bin") == fixture
             and read(RUN / "native/fixture-inventory.json") == fixture_description,
             "all original fixture bytes unchanged")
        review, checked = namespace["verify_native_stdout"](out, err, fixture, fixture_description)
        need(review["status"] == "FINITE_ORIGINAL_OBJECT_NATIVE_COMPOSITION_PASS"
             and review["blocking_findings"] == [], "independent full-row integer and guard verification")
        retain("observations/native-results.json", namespace["serialized"](review))
        retain("observations/checked-records.jsonl", checked)
        after = environment_snapshot()
        retain("environment/after.json", serialized(after))
        need(after == before, "all measured local tools/configuration stable")
        need(all(read(RUN / "objects" / (role + ".o")) == raw for role, raw in objects.items()),
             "all original HIA bytes unchanged after native process")
        need(all(read(path) == saved[name] for name, (path, _) in PINS.items()), "all frozen sources unchanged")
        need(len(commands) == 4 and all(row["process_starts"] == row["spawn_attempts"] == 1
             and row["exit_code"] == 0 for row in commands), "four ordered direct successful invocations, no retry")
        need(inventory() == expected, "complete local raw inventory equals initially observed bytes")
        report = {"schema": "heptakernel.percpu-views-local-native-once.v1",
            "status": "LOCAL_FINITE_ORIGINAL_OBJECT_NATIVE_COMPOSITION_PASS", "blocking_findings": [],
            "local_execution_separate_from_GitHub_CI": True, "GitHub_CI_result": None,
            "fixed_contract": identity(saved["contract.json"]), "source_peer": identity(saved["independent-source-review.json"]),
            "harness": identity(saved["harness.c"]), "numeric_reader": identity(saved["review_native.py"]),
            "private_identifier_correction": identity(saved["private-identifier-correction.json"]),
            "source_peer_covers": "original91f baseline; root-authorized four private identifier correction separately bound",
            "new_revision_peer_not_claimed_by_this_execution": True,
            "original_objects": {role: identity(raw) for role, raw in objects.items()},
            "all_original_HIA_objects_unchanged": True, "original_HIA_compiler_calls": 0,
            "original_HIA_objects_recompiled": False, "direct_processes": commands,
            "native_build": build, "native_command": native,
            "original_native_stdout": identity(out), "original_native_stderr": identity(err),
            "independent_data_review": identity(read(RUN / "observations/native-results.json")),
            "checked_records": identity(checked), "complete_actual_summary": review["original_summary_data"],
            "per_operation_entries": review["per_operation_entries"],
            "shape_failures_with_valid_backing": review["shape_failures_with_valid_backing"],
            "caller_borrow_refusals_before_entry": review["caller_borrow_refusals_before_entry"],
            "precise_slow_compositions": review["precise_slow_compositions"],
            "fast_compositions_without_sum_or_exact_entries": review["fast_compositions_without_sum_or_exact_entries"],
            "measured_local_environment_before": identity(read(RUN / "environment/before.json")),
            "measured_local_environment_after": identity(read(RUN / "environment/after.json")),
            "all_measured_tools_and_configs_unchanged": True, "explicit_C_flags": FLAGS,
            "caps": {"file": CAP_FILE, "whole_data": CAP_TOTAL, "members": 96, "build_seconds": 120, "native_seconds": 120},
            "raw_pre_report_inventory": expected, "whole_original_streams_retained": True,
            "boundaries": review["boundaries"]}
        retain("report.json", serialized(report))
        need(inventory() == expected, "all original final local files remain identical")
        archive_id, manifest_id, count, total = archive_original()
        print(json.dumps({"status": report["status"], "report": identity(read(RUN / "report.json")),
              "review": report["independent_data_review"], "native_summary": report["complete_actual_summary"],
              "archive": archive_id, "manifest": manifest_id, "original_files": count,
              "total_local_saved_bytes": total, "original_HIA_compiler_calls": 0}, sort_keys=True), flush=True)
        return 0
    except BaseException as error:
        failure = {"schema": "heptakernel.percpu-views-local-native-failure.v1", "status": "FAILED",
                   "error_type": type(error).__name__, "message": str(error),
                   "traceback": traceback.format_exc(), "original_commands": commands,
                   "original_HIA_compiler_calls": 0, "no_retry_performed": True}
        try:
            save(RUN / "failure.json", serialized(failure))
            archive_original()
        except BaseException as secondary:
            failure["preservation_error"] = {"type": type(secondary).__name__, "message": str(secondary)}
        print(json.dumps(failure, sort_keys=True), flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
