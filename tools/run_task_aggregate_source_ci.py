#!/usr/bin/env python3
"""Run the frozen aggregate Python SOURCE driver from an immutable checkout.

This launcher copies exact repository bytes into a fresh private directory.
It does not generate or edit HIA, import the checkout, or change the frozen
driver, interpreter, cases or selection. The single child is ordinary isolated
Python. Its outputs are preserved on success, failure and timeout.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import stat
import subprocess
import sys
import traceback

INPUTS = [
    {
        "role": "subject",
        "path": "src/task_aggregate_owner_plan_v1.hepta",
        "basename": "task-aggregate-source-r1-subject-61e004b33c91a8a4e34abd02273dd14a0f01aa49.hepta",
        "bytes": 116990,
        "sha256": "b5e25b8a5ef971d43bed6ab24ad3c7921190ade08d1292508ffab7a66e655600",
        "git_blob": "61e004b33c91a8a4e34abd02273dd14a0f01aa49"
    },
    {
        "role": "vm",
        "path": "tests/task_aggregate_source_vm.py",
        "basename": "task-aggregate-source-r1-vm-7704818d957f205892305e6d6560899382b31ce8.py",
        "bytes": 41198,
        "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6",
        "git_blob": "7704818d957f205892305e6d6560899382b31ce8"
    },
    {
        "role": "conformance",
        "path": "tests/task_aggregate_source_conformance.json",
        "basename": "task-aggregate-source-r1-conformance-f14660bf354ee73bd591db92236df2d6a1bbd722.json",
        "bytes": 297463,
        "sha256": "a4c6d9d5478e5e8e4b1fa4b570c27f1d4a5afc4cc5142bbc5fc2d6906c321875",
        "git_blob": "f14660bf354ee73bd591db92236df2d6a1bbd722"
    },
    {
        "role": "complete260_part0",
        "path": "tests/task_aggregate_source_cases.part-000.jsonpart",
        "basename": "task-aggregate-source-r1-complete260.part-000-ca85846d7b552c562787ec37679ab62a26c2d571.jsonpart",
        "bytes": 900000,
        "sha256": "e563e3f68382bfaa4b248ce6c902cb3c22bea3bcd980abedfff6cb178023b7eb",
        "git_blob": "ca85846d7b552c562787ec37679ab62a26c2d571"
    },
    {
        "role": "complete260_part1",
        "path": "tests/task_aggregate_source_cases.part-001.jsonpart",
        "basename": "task-aggregate-source-r1-complete260.part-001-ce5578cfb0e3e9a709048ad1c45ba15ac7db555a.jsonpart",
        "bytes": 900000,
        "sha256": "53b5c1b0ea41ab49fb711ff5f2a9159d9cb46d9b2c37b7504c4522b0fbc73758",
        "git_blob": "ce5578cfb0e3e9a709048ad1c45ba15ac7db555a"
    },
    {
        "role": "complete260_part2",
        "path": "tests/task_aggregate_source_cases.part-002.jsonpart",
        "basename": "task-aggregate-source-r1-complete260.part-002-778d17cb02ef9bf7aeb83b931ca92514475d0e3f.jsonpart",
        "bytes": 900000,
        "sha256": "0719be785620ed23590bd2db0f835cd566239f2e61827e9e4ade3dbf965dc167",
        "git_blob": "778d17cb02ef9bf7aeb83b931ca92514475d0e3f"
    },
    {
        "role": "complete260_part3",
        "path": "tests/task_aggregate_source_cases.part-003.jsonpart",
        "basename": "task-aggregate-source-r1-complete260.part-003-ef532bfc240504b9dbc712d786cdf4144a24183f.jsonpart",
        "bytes": 900000,
        "sha256": "49032566bb11fe1497e4f562ab898ec172331aa6f5f2e4ce7692da1fccc8d0af",
        "git_blob": "ef532bfc240504b9dbc712d786cdf4144a24183f"
    },
    {
        "role": "complete260_part4",
        "path": "tests/task_aggregate_source_cases.part-004.jsonpart",
        "basename": "task-aggregate-source-r1-complete260.part-004-bb5796b544ac145869ba1e72f539b6de1e572a93.jsonpart",
        "bytes": 531162,
        "sha256": "8d22becda96a16eee9635c56148834fa3d2fd2ec4da5e31a77c518ab620e1cef",
        "git_blob": "bb5796b544ac145869ba1e72f539b6de1e572a93"
    },
    {
        "role": "driver",
        "path": "tools/run_task_aggregate_source.py",
        "basename": "task-aggregate-owner-source-r1.py",
        "bytes": 43180,
        "sha256": "fc7962a898743b535529bcbd061546df90d03a52a41c178f8fba187e677c6503",
        "git_blob": "41d3555ba82bd848fee3fb1619169993a2e2bfb7"
    }
]
SELECTION = b'''{
  "case_identity": {
    "bytes": 4131162,
    "git_blob": "2f028c467af0fdb50ca55a5dc65d3a332f0bd864",
    "sha256": "383958431cfb020decc9b6ca1e0c787344720da34e0a98a37938485abac10628"
  },
  "expected_counts": {
    "authority_valid": 103,
    "observer_refusals": 13,
    "original_inputs": 260,
    "parse_refusals": 63,
    "rearm_plans": 55,
    "runtime_conformance": 71,
    "subject_calls": 520
  },
  "input_files": {
    "complete260_part0": {
      "basename": "task-aggregate-source-r1-complete260.part-000-ca85846d7b552c562787ec37679ab62a26c2d571.jsonpart",
      "bytes": 900000,
      "git_blob": "ca85846d7b552c562787ec37679ab62a26c2d571",
      "sha256": "e563e3f68382bfaa4b248ce6c902cb3c22bea3bcd980abedfff6cb178023b7eb"
    },
    "complete260_part1": {
      "basename": "task-aggregate-source-r1-complete260.part-001-ce5578cfb0e3e9a709048ad1c45ba15ac7db555a.jsonpart",
      "bytes": 900000,
      "git_blob": "ce5578cfb0e3e9a709048ad1c45ba15ac7db555a",
      "sha256": "53b5c1b0ea41ab49fb711ff5f2a9159d9cb46d9b2c37b7504c4522b0fbc73758"
    },
    "complete260_part2": {
      "basename": "task-aggregate-source-r1-complete260.part-002-778d17cb02ef9bf7aeb83b931ca92514475d0e3f.jsonpart",
      "bytes": 900000,
      "git_blob": "778d17cb02ef9bf7aeb83b931ca92514475d0e3f",
      "sha256": "0719be785620ed23590bd2db0f835cd566239f2e61827e9e4ade3dbf965dc167"
    },
    "complete260_part3": {
      "basename": "task-aggregate-source-r1-complete260.part-003-ef532bfc240504b9dbc712d786cdf4144a24183f.jsonpart",
      "bytes": 900000,
      "git_blob": "ef532bfc240504b9dbc712d786cdf4144a24183f",
      "sha256": "49032566bb11fe1497e4f562ab898ec172331aa6f5f2e4ce7692da1fccc8d0af"
    },
    "complete260_part4": {
      "basename": "task-aggregate-source-r1-complete260.part-004-bb5796b544ac145869ba1e72f539b6de1e572a93.jsonpart",
      "bytes": 531162,
      "git_blob": "bb5796b544ac145869ba1e72f539b6de1e572a93",
      "sha256": "8d22becda96a16eee9635c56148834fa3d2fd2ec4da5e31a77c518ab620e1cef"
    },
    "conformance": {
      "basename": "task-aggregate-source-r1-conformance-f14660bf354ee73bd591db92236df2d6a1bbd722.json",
      "bytes": 297463,
      "git_blob": "f14660bf354ee73bd591db92236df2d6a1bbd722",
      "sha256": "a4c6d9d5478e5e8e4b1fa4b570c27f1d4a5afc4cc5142bbc5fc2d6906c321875"
    },
    "driver": {
      "basename": "task-aggregate-owner-source-r1.py",
      "bytes": 43180,
      "git_blob": "41d3555ba82bd848fee3fb1619169993a2e2bfb7",
      "sha256": "fc7962a898743b535529bcbd061546df90d03a52a41c178f8fba187e677c6503"
    },
    "subject": {
      "basename": "task-aggregate-source-r1-subject-61e004b33c91a8a4e34abd02273dd14a0f01aa49.hepta",
      "bytes": 116990,
      "git_blob": "61e004b33c91a8a4e34abd02273dd14a0f01aa49",
      "sha256": "b5e25b8a5ef971d43bed6ab24ad3c7921190ade08d1292508ffab7a66e655600"
    },
    "vm": {
      "basename": "task-aggregate-source-r1-vm-7704818d957f205892305e6d6560899382b31ce8.py",
      "bytes": 41198,
      "git_blob": "7704818d957f205892305e6d6560899382b31ce8",
      "sha256": "c246d5c8884de1a53bde28603a10cccebaae5f2e8fb00d84e42e5e3c9ed6bdc6"
    }
  },
  "schema": "heptakernel.task-aggregate-source-validation.selection.v1",
  "subject_candidate": "a561bf595fc90192b1a856e6e66d35d3fb2f0df9"
}
'''
SELECTION_IDENTITY = {"bytes": 3285,
    "sha256": "9053bbaed1a6f051c5e1c67af514136d06ae5963a163726280c26539f48a6ff0",
    "git_blob": "e997eea766ec0fd6a600ac758805f12c3715048c"}
BASE_LEAF = "task-aggregate-owner-plan-v1-source-r1"
CHILD_MEMORY_BYTES = 1073741824
CHILD_TIMEOUT_SECONDS = 1200
CHILD_NICE = 10
CHILD_ENV = {"LC_ALL": "C.UTF-8", "TZ": "UTC"}

def require(ok, message):
    if not ok:
        raise ValueError(message)



def canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))



def unique_json(text):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON input key")
            value[key] = item
        return value
    return json.loads(text, object_pairs_hook=unique)



def identity(data):
    require(type(data) is bytes, "identity uses exact bytes")
    return {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()}



def stat_fields(value):
    return {"device": value.st_dev, "inode": value.st_ino, "bytes": value.st_size,
            "mtime_ns": value.st_mtime_ns, "ctime_ns": value.st_ctime_ns,
            "mode": stat.S_IMODE(value.st_mode), "st_mode": value.st_mode,
            "nlink": value.st_nlink}



def exact_read(path, expected):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            stat.S_IMODE(before.st_mode) == 0o600, "ordinary single-link 0600 input")
    with path.open("rb") as handle:
        descriptor_before = os.fstat(handle.fileno())
        require(stat_fields(before) == stat_fields(descriptor_before), "path/descriptor before identity")
        raw = handle.read()
        descriptor_after = os.fstat(handle.fileno())
    after = path.lstat()
    require(stat_fields(before) == stat_fields(descriptor_after) == stat_fields(after),
            "input unchanged across complete read")
    got = identity(raw)
    require(got == {key: expected[key] for key in ("bytes", "sha256", "git_blob")},
            "complete pinned input bytes")
    return raw, {"path": str(path), "identity": got, "before": stat_fields(before),
                 "after": stat_fields(after), "complete": True}



def canonical_output(raw, repository):
    require(type(raw) is str and bool(raw), "explicit fresh output path")
    output = Path(raw)
    require(output.is_absolute() and str(output) == raw and
            output.resolve(strict=False) == output, "canonical absolute output spelling")
    require(not os.path.lexists(output), "output must not already exist")
    require(output.parent.is_dir() and output.parent.resolve(strict=True) == output.parent,
            "existing canonical output parent")
    require(output != repository and repository not in output.parents and
            output not in repository.parents, "output and checkout must be disjoint")
    return output


def read_checkout(repository, pin):
    path = repository / pin["path"]
    require(path.resolve(strict=True) == path and repository in path.parents,
            "canonical repository file without symlink components")
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "ordinary single-link repository input")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        descriptor_before = os.fstat(handle.fileno())
        require(stat_fields(before) == stat_fields(descriptor_before), "checkout descriptor identity")
        raw = handle.read(pin["bytes"] + 1)
        descriptor_after = os.fstat(handle.fileno())
    after = path.lstat()
    require(stat_fields(before) == stat_fields(descriptor_after) == stat_fields(after),
            "checkout input unchanged across full bounded read")
    require(identity(raw) == {key: pin[key] for key in ("bytes", "sha256", "git_blob")},
            "complete frozen checkout bytes")
    return raw, {"path": str(path), "identity": identity(raw),
                 "before": stat_fields(before), "after": stat_fields(after)}


def write_private(path, raw):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600 and
            info.st_nlink == 1 and info.st_size == len(raw), "complete private create-only file")


def child_limits():
    resource.setrlimit(resource.RLIMIT_AS, (CHILD_MEMORY_BYTES, CHILD_MEMORY_BYTES))
    require(resource.getrlimit(resource.RLIMIT_AS) ==
            (CHILD_MEMORY_BYTES, CHILD_MEMORY_BYTES), "exact child address-space limit")
    current_nice = os.getpriority(os.PRIO_PROCESS, 0)
    require(current_nice <= CHILD_NICE, "cannot silently weaken nice requirement")
    if current_nice < CHILD_NICE:
        os.nice(CHILD_NICE - current_nice)
    require(os.getpriority(os.PRIO_PROCESS, 0) == CHILD_NICE, "exact child nice value")
    # No RLIMIT_CPU or CPU quota is added. The frozen host request omits CPU.


def verify_completed_report(path):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            stat.S_IMODE(before.st_mode) == 0o600 and before.st_size <= 1048576,
            "bounded complete ordinary report")
    with path.open("rb") as handle:
        require(stat_fields(before) == stat_fields(os.fstat(handle.fileno())),
                "report path/descriptor identity")
        raw = handle.read(1048577)
        after_fd = os.fstat(handle.fileno())
    after = path.lstat()
    require(stat_fields(before) == stat_fields(after_fd) == stat_fields(after),
            "completed report stable")
    report = unique_json(raw.decode("utf-8"))
    require(report["schema"] == "heptakernel.task-aggregate-source-validation.actual-report.v1"
            and report["status"] == "PASS" and report["tests_run"] == 5 and
            report["errors"] == 0 and report["failures"] == 0, "real five-method unittest result")
    require(report["original_inputs"] == 260 and report["task_cases_returned"] == 520 and
            report["language_records"] == 134 and report["observer_refusals"] == 13,
            "complete original three-stream row counts")
    require({key: report["counters"][key] for key in ("parses", "calls", "returns", "stores")} ==
            {"parses": 135, "calls": 578, "returns": 554, "stores": 170308},
            "frozen actual counter subset")
    require(report["bounds"] == {"instruction_fuel": 65536, "block_fuel": 8192,
            "active_frames": 4, "physical_parameters": 16, "public_physical_parameters": 6,
            "instructions_per_block": 64} and report["native_or_privileged_qualification"] is False,
            "unchanged SOURCE-only execution bounds")
    require(report["selection_identity"] == SELECTION_IDENTITY, "original selection byte identity")
    pins = {pin["role"]: pin for pin in INPUTS}
    for field, role in (("source_identity", "subject"), ("consumer_identity", "vm")):
        require(report[field] == {key: pins[role][key] for key in ("bytes", "sha256", "git_blob")},
                "actual report input identity")
    require(report["complete_cases_identity"] == unique_json(SELECTION.decode("ascii"))["case_identity"],
            "complete concatenated case identity")
    expected_files = {"inputs.json", "unittest.stdout.txt", "unittest.stderr.txt", "unittest.log",
                      "task-cases.jsonl", "language-conformance.jsonl", "observer-refusals.jsonl"}
    require(set(report["files"]) == expected_files and
            {item.name for item in path.parent.iterdir()} == expected_files | {"report.json"},
            "exact eight driver files")
    return {"path": str(path), "identity": identity(raw), "before": stat_fields(before),
            "after": stat_fields(after), "tests_run": report["tests_run"],
            "task_cases_returned": report["task_cases_returned"],
            "language_records": report["language_records"],
            "observer_refusals": report["observer_refusals"], "counters": report["counters"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True,
                        help="fresh canonical absolute directory outside this checkout")
    args = parser.parse_args()
    require(os.name == "posix" and sys.platform.startswith("linux"), "Linux ordinary SOURCE launcher")
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "invoke launcher with -I -S -B")
    repository = Path(__file__).resolve(strict=True).parents[1]
    output = canonical_output(args.output, repository)
    require(identity(SELECTION) == SELECTION_IDENTITY, "exact frozen stdin")
    selection = unique_json(SELECTION.decode("ascii"))
    require(set(selection["input_files"]) == {pin["role"] for pin in INPUTS}, "exact nine source roles")
    source_raw, source_before = {}, {}
    for pin in INPUTS:
        require(selection["input_files"][pin["role"]] ==
                {key: pin[key] for key in ("basename", "bytes", "sha256", "git_blob")},
                "repository mapping agrees with frozen selection")
        source_raw[pin["role"]], source_before[pin["role"]] = read_checkout(repository, pin)
    os.umask(0o077)
    output.mkdir(mode=0o700)
    workspace = output / "workspace"
    workspace.mkdir(mode=0o700)
    staged = {}
    for pin in INPUTS:
        path = workspace / pin["basename"]
        write_private(path, source_raw[pin["role"]])
        _, staged[pin["role"]] = exact_read(path, pin)
    write_private(output / "selection.json", SELECTION)
    base = workspace / BASE_LEAF
    require(not os.path.lexists(base), "frozen driver owns the fresh base")
    driver = workspace / selection["input_files"]["driver"]["basename"]
    command = [sys.executable, "-I", "-S", "-B", str(driver), str(base)]
    record = {"schema": "heptakernel.task-aggregate-source-ci.actual-run.v1",
              "repository": str(repository), "output": str(output),
              "python": {"executable": sys.executable, "version": sys.version},
              "command": command, "cwd": str(workspace), "env": CHILD_ENV,
              "limits": {"address_space_bytes": CHILD_MEMORY_BYTES,
                         "timeout_seconds": CHILD_TIMEOUT_SECONDS, "nice": CHILD_NICE,
                         "cpu_quota": "omitted", "host_runtime_equivalence": False},
              "selection": SELECTION_IDENTITY, "checkout_before": source_before,
              "staged_before": staged, "source_report": None,
              "child_returncode": None, "source_pass": False}
    returncode = 125
    try:
        with (output / "driver.stdout.txt").open("xb") as stdout, \
                (output / "driver.stderr.txt").open("xb") as stderr:
            try:
                completed = subprocess.run(command, input=SELECTION, cwd=workspace,
                    env=CHILD_ENV, stdout=stdout, stderr=stderr,
                    timeout=CHILD_TIMEOUT_SECONDS, check=False, preexec_fn=child_limits)
                record["child_returncode"] = completed.returncode
                record["timed_out"] = False
                returncode = completed.returncode
            except subprocess.TimeoutExpired:
                record["timed_out"] = True
                returncode = 124
        record["checkout_after"], record["staged_after"] = {}, {}
        for pin in INPUTS:
            _, record["checkout_after"][pin["role"]] = read_checkout(repository, pin)
            require(record["checkout_after"][pin["role"]]["before"] ==
                    source_before[pin["role"]]["before"], "checkout metadata unchanged after child")
            _, record["staged_after"][pin["role"]] = exact_read(workspace / pin["basename"], pin)
            require(record["staged_after"][pin["role"]]["before"] ==
                    staged[pin["role"]]["before"], "private input metadata unchanged after child")
        if returncode == 0:
            record["source_report"] = verify_completed_report(base / "source-controls-r1/report.json")
            record["source_pass"] = True
    except Exception as error:
        record["launcher_error"] = type(error).__name__ + ": " + str(error)
        record["source_pass"] = False
        returncode = 125
        traceback.print_exc()
    finally:
        write_private(output / "ci-run.json", (canonical(record) + "\n").encode("utf-8"))
    if record["source_pass"]:
        print("AGGREGATE_SOURCE_PASS tests=5 task_rows=520 language_rows=134 observer_rows=13")
    else:
        print("AGGREGATE_SOURCE_FAILED; preserved output: " + str(output), file=sys.stderr)
    return returncode


if __name__ == "__main__":
    raise SystemExit(main())
