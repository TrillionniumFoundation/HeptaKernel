#!/usr/bin/env python3
"""Bind the reviewed default104 candidate to one fresh original-path adoption.

This controller does not publish a commit or execute guests. It preserves all
completed campaign receipts and uses the unchanged original104 verifier once.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time

WORK = Path("/home/qian-qi/heptakernel-0095-work")
ACTIVE = WORK / "HeptaKernel"
PUBLISHER = Path("/home/qian-qi/heptakernel-0095-publish")
FROZEN = "450a7dafa9d8e6957291b7597082ba612afea89d"
EVIDENCE = "66bda445c72f88aca316edae6619a82989ab9dec"
OUTPUT = WORK / "default104-entry-continuity-v1"
ENTRY = WORK / "production-default104-v2-r1"
PREFLIGHT = WORK / "check-runtime104-latest-main-v1.py"
QUALIFICATION = WORK / (
    "runtime104-delivery-v1/publish/"
    "validation/native-disk-init-memory-commit-runtime-v1-20261230/"
    "qualified-full24-with-pipeline-replay-r1/qualification.json")
BUILD = WORK / "cold-memory-v1/runtime104/report.json"
SAVED_NATIVE_INVENTORY = WORK / "runtime104-latest-main-preflight-r1/report.json"
PREFLIGHT_SHA = "40716d2ddc3bda439a2b6eefd52d5e71dd99000220c8c5ff76b92ab866ac16f3"
QUALIFICATION_SHA = "5dfc7cbaee005e80f94737192e09e095dd2f4e91a1b482a4fcf099502458eabe"
SAVED_NATIVE_INVENTORY_SHA = "fb2fa036cba5c4d15329130f3b218de843d12934d62f8c7dfb52383df7dbebba"
FROZEN_MAKE_SHA = "eacf7b7a4c711b51c9534553c9d38e88ae73b9308b1e6633ad534bc2776d0521"
CONTROL = {
    "tools/qualify_hia_cold_memory_runtime_v1.py":
        (20956, "39f5ac601489a4def6a3723b5e82f26bf02a529e4b260e9ca7efeceb0e9c9a83"),
    "tools/runtime_build_processes.py":
        (2401, "7bcbad5aa9277645e925ead4916ad2223c152c6495d03a44d5d7a22b97f24ee6"),
    "tools/ensure_hia_production_boot_v2.py":
        (12597, "95a2781d2532704a80a1548310c24a6e1874cac422f81ca62c18bfd93d401640"),
    "tools/hia_production_boot_v2.mk":
        (3433, "86101f8e6e796757cd01214508bac2ffe8b70fc8aae7dd4fb925cb2960a69f4a"),
}
SEVEN = {
    ".github/workflows/hia-production-kernel-entry-v1.yml":
        (9859, "a45faa2f60f00c13010d0bf20e0551aaa92d5475f94649f563b63c4a1d1f2121"),
    ".github/workflows/hia-production-kernel-entry-v2.yml":
        (10222, "565d55ff211b4c8e8e13075895090abb41d8aef954f6c9f53ce3a8e2f870b2b5"),
    "docs/build.md":
        (60319, "d389e9b62522b9021d5a9e9f6d4c84313e865c589f85e73648a564900ae35747"),
    "docs/hia-cold-memory-runtime-pipeline-v1.md":
        (6020, "cfd8b86787cc86787ebc79e5fc9a42232864026db03426cf6d12471879b317cd"),
    "docs/production-kernel-entry-v1.md":
        (11158, "aa1ab066e2d4c5e6f1fa6f788945b1006a4021e4f68d3d439727db39eb8e39a8"),
    "docs/production-kernel-entry-v2.md":
        (6791, "3718f0f46e7e894f6a915141f3ad8c6b88ba82ae51a92bdad9e30b098eb99bf7"),
    "tests/test_hia_production_boot_v2.py":
        (11446, "80cad9f03d668dc64cf55d200ee7a2d601071f824c771ff43ef236ef04e450e7"),
}
NINE = set(SEVEN) | {"Makefile", "README.md"}
OLD_FRONTIER = (
    "The default build still selects the 102-object [production entry](docs/production-kernel-entry-v1.md).\n"
    "An explicit [runtime104 entry](docs/production-kernel-entry-v2.md) now drives the\n"
    "original cold-paging and memory-publication builders. Its dedicated workflow\n"
    "retains the complete 24-case runtime104 production matrix. The\n")
NEW_FRONTIER = (
    "The default build selects the 104-object [production entry](docs/production-kernel-entry-v2.md),\n"
    "which drives the original cold-paging and memory-publication builders. The\n"
    "retained [runtime102 entry](docs/production-kernel-entry-v1.md) remains available\n"
    "through " + chr(96) + "make production-kernel" + chr(96) +
    ". The default-entry workflow retains the complete\n"
    "24-case runtime104 production matrix. The\n")


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    path = Path(path)
    require(path.is_absolute() and not path.is_symlink(), "canonical regular file required")
    path = path.resolve(strict=True)
    metadata = path.stat()
    require(stat.S_ISREG(metadata.st_mode), "regular file required")
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                mode=stat.S_IMODE(metadata.st_mode))


def bytes_match(row, expected):
    return all(row[key] == expected[key] for key in ("bytes", "sha256"))


def collect_receipts(value, rows):
    if isinstance(value, dict):
        if set(value) == {"path", "bytes", "sha256"}:
            require(value["path"] not in rows or rows[value["path"]] == value,
                    "conflicting immutable receipt")
            rows[value["path"]] = value
        else:
            for item in value.values():
                collect_receipts(item, rows)
    elif isinstance(value, list):
        for item in value:
            collect_receipts(item, rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-main", required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--patch", type=Path, required=True)
    args = parser.parse_args()
    require(re.fullmatch("[0-9a-f]{40}", args.expected_main), "fixed expected main required")
    require(re.fullmatch("[0-9a-f]{64}", args.manifest_sha256), "fixed manifest digest required")
    require(__debug__ and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python3 -I -S -B without optimization")
    require(os.environ.get("LANG") == os.environ.get("LC_ALL") == "C", "C locale required")
    require(all(not os.environ.get(key) for key in ("MAKEFLAGS", "MFLAGS", "MAKEFILES")),
            "uncontrolled Make environment")
    require(not os.path.lexists(ENTRY), "fresh entry output required")
    for key in tuple(os.environ):
        if key.startswith("GIT_TRACE") or key == "GIT_CURL_VERBOSE":
            os.environ.pop(key)
    os.environ["GIT_TERMINAL_PROMPT"] = "0"

    controls_before = {name: identity(ACTIVE / name) for name in CONTROL}
    require(all((row["bytes"], row["sha256"]) == CONTROL[name]
                for name, row in controls_before.items()), "original orchestration source changed")
    require(identity(PREFLIGHT)["sha256"] == PREFLIGHT_SHA, "reviewed preflight changed")
    require(identity(QUALIFICATION)["sha256"] == QUALIFICATION_SHA, "published qualification changed")
    saved_native_identity = identity(SAVED_NATIVE_INVENTORY)
    require((saved_native_identity["bytes"], saved_native_identity["sha256"]) ==
            (195729, SAVED_NATIVE_INVENTORY_SHA), "retained native mode inventory changed")
    manifest_identity = identity(args.manifest)
    require(manifest_identity["sha256"] == args.manifest_sha256, "candidate manifest changed")
    sys.path.insert(0, str(ACTIVE / "tools"))
    import qualify_hia_cold_memory_runtime_v1 as pipeline
    require(pipeline.ROOT == ACTIVE and pipeline.DEEP_VERIFICATION_TIMEOUT == 7200,
            "original root or verifier deadline changed")
    output = pipeline.fresh(OUTPUT)
    manifest = pipeline.read(args.manifest)
    report = dict(schema="heptakernel.default104-current-entry-continuity.v1",
                  status="RUNNING", output=str(output), expected_main=args.expected_main,
                  source_commit_before=FROZEN, published_runtime104_commit=EVIDENCE,
                  driver=identity(Path(__file__).resolve()), manifest=manifest_identity,
                  patch=identity(args.patch), commands=[], git_commands=[],
                  started_unix_ns=time.time_ns(), new_guest_executions=0,
                  new_compiler_invocations=0, new_native_calls=0,
                  original_guest_boots_repeated=0, actual_git_push=False,
                  default_switch_published=False, full_linux_acceptance="HOLD")

    def save():
        pipeline.save(output / "report.json", report)

    def git(stage, arguments, *, timeout=600):
        argv = ["/usr/bin/git", "--no-optional-locks", "-c", "credential.interactive=false",
                "-c", "gc.auto=0", *arguments]
        env = dict(os.environ, **pipeline.stage_environment(output))
        started = time.monotonic_ns()
        process, failure, cleanup_error, stopped = None, None, None, False
        handlers = {n: signal.getsignal(n) for n in (signal.SIGINT, signal.SIGTERM)}
        def interrupted(number, frame):
            raise InterruptedError("Git stage interrupted by signal " + str(number))
        for number in handlers:
            signal.signal(number, interrupted)
        try:
            with tempfile.TemporaryFile(dir=output / "temporary") as out, \
                    tempfile.TemporaryFile(dir=output / "temporary") as err:
                try:
                    process = subprocess.Popen(argv, cwd=ACTIVE, env=env, stdout=out,
                                               stderr=err, start_new_session=True)
                    pipeline.processes.wait_without_reaping(process, timeout)
                except BaseException as error:
                    failure = error
                finally:
                    try:
                        stopped = pipeline.processes.stop_process_group(process)
                    except BaseException as error:
                        cleanup_error = type(error).__name__
                        if failure is None:
                            failure = error
                out.seek(0); err.seek(0)
                stdout, stderr = out.read(), err.read()
        finally:
            for number, handler in handlers.items():
                signal.signal(number, handler)
        labels = (b"Authentication failed", b"could not read Username",
                  b"could not read Password", b"Permission denied",
                  b"Repository not found", b"RPC failed", b"would be overwritten")
        report["git_commands"].append(dict(
            stage=stage, argv=argv, cwd=str(ACTIVE),
            environment=pipeline.stage_environment(output), timeout_seconds=timeout,
            pid=None if process is None else process.pid,
            exit=None if process is None else process.returncode,
            start_new_session=True, process_group_stopped=stopped,
            error_type=None if failure is None else type(failure).__name__,
            cleanup_error=cleanup_error, timed_out=isinstance(failure, subprocess.TimeoutExpired),
            duration_monotonic_ns=time.monotonic_ns()-started,
            stdout_bytes=len(stdout), stderr_bytes=len(stderr),
            stdout_sha256=hashlib.sha256(stdout).hexdigest(),
            stderr_sha256=hashlib.sha256(stderr).hexdigest(),
            diagnostic_matches=[x.decode() for x in labels if x in stdout or x in stderr],
            raw_git_output_retained_or_printed=False))
        save()
        require(failure is None and cleanup_error is None and stopped and
                process is not None and process.returncode == 0, "Git stage failed: " + stage)
        return stdout

    def native_snapshot(expected):
        result = {name: identity(ACTIVE / name) for name in expected}
        require(all(result[name] == row for name, row in expected.items()),
                "qualified native path, bytes, hash or mode changed")
        return result

    def unchanged_receipts(expected):
        return {name: identity(Path(name)) for name in expected}

    def same_parent(stage):
        fields = git(stage, ["ls-remote", "--exit-code", "origin", "refs/heads/main"]).decode("ascii").split()
        require(fields == [args.expected_main, "refs/heads/main"], "remote main advanced")

    save()
    try:
        require(manifest["schema"] == "heptakernel.default104-reviewed-candidate.v1" and
                manifest["expected_main"] == args.expected_main, "candidate parent mismatch")
        require(re.fullmatch("[0-9a-f]{40}", manifest["expected_tree"]),
                "fixed candidate parent tree required")
        require(set(manifest["candidate_files"]) == set(manifest["base_files"]) == NINE,
                "exact nine candidate paths required")
        require(bytes_match(report["patch"], manifest["patch"]), "reviewed patch changed")
        for name, (size, digest) in SEVEN.items():
            row = manifest["candidate_files"][name]
            require((row["bytes"], row["sha256"]) == (size, digest),
                    "previously reviewed candidate bytes changed: " + name)
        qualification = pipeline.read(QUALIFICATION)
        require(qualification["status"] == "PASS" and
                qualification["original_pipeline_total_guest_boots"] == 48 and
                set(qualification["saved_pipeline_candidates"]) == {"paging", "memory"} and
                qualification["saved_pipeline_new_guest_executions"] == 0,
                "completed original campaign and saved pipeline required")
        receipts = {}
        collect_receipts(qualification, receipts)
        require(len(receipts) == 16, "complete immutable qualification receipt set required")
        protected_before = unchanged_receipts(receipts)
        require(all(bytes_match(protected_before[name], row) for name, row in receipts.items()),
                "published original qualification receipt changed")
        protected_before.update({str(QUALIFICATION): identity(QUALIFICATION),
                                 str(SAVED_NATIVE_INVENTORY): saved_native_identity})
        report["original_receipts_before"] = protected_before
        build_native = pipeline.read(BUILD)["source_inputs"]
        retained_native = pipeline.read(SAVED_NATIVE_INVENTORY)
        require(retained_native["status"] == "SOURCE_IDENTITY_MATCH" and
                retained_native["source_commit"] == FROZEN and
                retained_native["compared_source_files"] == 605 and
                retained_native["differences"] == [] and
                retained_native["qualification"] == qualification,
                "retained qualified native inventory binding differs")
        native_expected = retained_native["source_inputs"]
        require(len(native_expected) == 605 and set(native_expected) == set(build_native) and
                not (set(native_expected) & NINE), "native closure and candidate scope overlap")
        require(all(bytes_match(row, build_native[name]) and
                    row["path"] == str(ACTIVE / name) and
                    set(row) == {"path", "bytes", "sha256", "mode"}
                    for name, row in native_expected.items()),
                "retained modes are not bound to the exact original build inputs")
        before = native_snapshot(native_expected)
        report["native_source_inputs"] = before
        report["control_source_inputs"] = controls_before
        original_make = identity(ACTIVE / "Makefile")
        require(original_make["sha256"] == FROZEN_MAKE_SHA,
                "original frozen Makefile changed")
        require(git("original-head", ["rev-parse", "HEAD"]).decode("ascii").strip() == FROZEN,
                "original checkout already moved")
        require(git("original-tracked-status", ["status", "--porcelain=v1", "--untracked-files=no"]) == b"",
                "original tracked checkout not clean")
        require(git("original-index-diff", ["diff", "--cached", "--name-only"]) == b"",
                "original index not clean")
        preflight_output = output / "parent-preflight"
        pipeline.execute(output, report, dict(
            stage="current-parent-source-preflight", script=str(PREFLIGHT),
            script_identity=pipeline.identity(PREFLIGHT),
            argv=[str(pipeline.PYTHON), "-I", "-S", "-B", str(PREFLIGHT),
                  "--expected-main", args.expected_main, "--output", str(preflight_output)],
            timeout_seconds=1800))
        preflight = pipeline.read(preflight_output / "report.json")
        require(preflight["status"] == "SOURCE_IDENTITY_MATCH" and
                preflight["current_main"] == args.expected_main and
                preflight["current_main_tree"] == manifest["expected_tree"] and
                preflight["compared_source_files"] == 605 and preflight["differences"] == [],
                "current-parent source preflight failed")
        require(preflight["source_inputs"] == before, "preflight source snapshot differs")
        require(preflight["qualification"] == qualification, "original qualification differs")
        report["current_parent_preflight"] = identity(preflight_output / "report.json")
        # Import into ACTIVE explicitly; never rely on publisher object sharing.
        index_before_fetch = git("active-index-before-parent-fetch", ["ls-files", "--stage", "-z"])
        same_parent("remote-before-active-parent-fetch")
        git("fetch-exact-parent-into-active",
            ["fetch", "--no-tags", "--filter=blob:none", "--no-write-fetch-head",
             "origin", args.expected_main], timeout=1800)
        require(git("imported-parent-commit", ["rev-parse", "--verify",
                    args.expected_main + "^{commit}"]).decode("ascii").strip() == args.expected_main,
                "imported parent commit differs")
        imported_tree = git("imported-parent-tree", ["rev-parse", "--verify",
                            args.expected_main + "^{tree}"]).decode("ascii").strip()
        require(imported_tree == manifest["expected_tree"] == preflight["current_main_tree"],
                "imported parent tree differs from both reviewed bindings")
        require(git("head-after-parent-fetch", ["rev-parse", "HEAD"]).decode("ascii").strip() == FROZEN and
                git("active-index-after-parent-fetch", ["ls-files", "--stage", "-z"]) == index_before_fetch and
                git("tracked-status-after-parent-fetch",
                    ["status", "--porcelain=v1", "--untracked-files=no"]) == b"",
                "parent import changed original HEAD, index or tracked checkout")
        require(native_snapshot(native_expected) == before and
                identity(ACTIVE / "Makefile") == original_make and
                unchanged_receipts(protected_before) == protected_before,
                "parent import changed original sources or retained receipts")
        report["active_parent_import"] = dict(commit=args.expected_main, tree=imported_tree,
            index_bytes=len(index_before_fetch), index_sha256=hashlib.sha256(index_before_fetch).hexdigest(),
            head_index_native_modes_make_and_receipts_unchanged=True)
        save()
        git("parent-retains-published104", ["merge-base", "--is-ancestor", EVIDENCE, args.expected_main])
        same_parent("remote-before-source-update")
        git("checkout-reviewed-parent", ["checkout", "--detach", args.expected_main], timeout=1800)
        require(git("current-head", ["rev-parse", "HEAD"]).decode("ascii").strip() == args.expected_main,
                "current parent checkout mismatch")
        require(git("current-parent-tracked-status", ["status", "--porcelain=v1", "--untracked-files=no"]) == b"",
                "current parent tracked checkout not clean")
        base = {name: (ACTIVE / name).read_bytes() for name in NINE}
        require(all(bytes_match(identity(ACTIVE / name), manifest["base_files"][name]) for name in NINE),
                "reviewed parent file differs")
        require(native_snapshot(native_expected) == before, "native input changed during parent checkout")
        git("candidate-apply-check", ["apply", "--check", str(args.patch)])
        git("apply-exact-nine-path-candidate", ["apply", str(args.patch)])
        changed = git("candidate-changed-paths", ["diff", "--name-only"]).decode().splitlines()
        require(len(changed) == 9 and set(changed) == NINE, "unexpected candidate change")
        require(git("candidate-index-diff", ["diff", "--cached", "--name-only"]) == b"", "index was staged")
        require(all(bytes_match(identity(ACTIVE / name), manifest["candidate_files"][name])
                    for name in NINE), "candidate bytes differ from reviewed manifest")
        candidate = {name: (ACTIVE / name).read_bytes() for name in NINE}
        include = b"include tools/hia_production_boot_v2.mk\n"
        new_goal, old_goal = b"all: production-kernel-v2\n", b"all: production-kernel\n"
        make = candidate["Makefile"]
        require(make.count(include) == make.count(new_goal) == 1 and
                make.replace(include, b"", 1).replace(new_goal, old_goal, 1) == base["Makefile"],
                "complete parent Makefile not preserved under exact two-change inverse")
        old_readme, new_readme = base["README.md"].decode(), candidate["README.md"].decode()
        require(old_readme.count(OLD_FRONTIER) == new_readme.count(NEW_FRONTIER) == 1 and
                new_readme.replace(NEW_FRONTIER, OLD_FRONTIER, 1) == old_readme,
                "complete parent README not preserved under frontier inverse")
        require(native_snapshot(native_expected) == before, "native input changed during candidate application")
        require({name: identity(ACTIVE / name) for name in CONTROL} == controls_before,
                "original drivers changed")
        make_argv = [
            "/usr/bin/make", "--no-print-directory",
            "HIA_PRODUCTION_V2_PYTHON=/usr/bin/python3",
            "HIA_PRODUCTION_V2_OUTPUT=" + str(ENTRY),
            "HIA_PRODUCTION_V2_ADOPT_BUILD_REPORT=" + str(BUILD)]
        report["current_candidate"] = {name: identity(ACTIVE / name) for name in sorted(NINE)}
        report["fresh_bare_make_argv"] = make_argv
        save()
        pipeline.execute(output, report, dict(
            stage="fresh-default104-bare-make-adoption", argv=make_argv,
            executable_identity=pipeline.identity("/usr/bin/make"), timeout_seconds=9000))
        import ensure_hia_production_boot_v2 as entry
        adopted = entry.check_report(ENTRY / "report.json")
        qualified = qualification["original_candidates"]["memory"]
        require(adopted["mode"] == "adopted" and adopted["native_objects"] == 104 and
                adopted["composition_report"] == qualified["build_report"] and
                adopted["kernel"] == qualified["kernel"], "exact qualified image continuity failed")
        require(adopted["new_guest_executions"] == 0 and
                len(adopted["commands"]) == 1 and adopted["commands"][0]["stage"] == "verify-runtime104",
                "unexpected entry execution scope")
        require(native_snapshot(native_expected) == before, "qualified native source changed")
        require(unchanged_receipts(protected_before) == protected_before,
                "completed campaign receipt changed during entry adoption")
        require({name: (ACTIVE / name).read_bytes() for name in NINE} == candidate,
                "candidate source changed during adoption")
        require({name: identity(ACTIVE / name) for name in CONTROL} == controls_before,
                "original entry driver changed during adoption")
        require(identity(Path(__file__).resolve()) == report["driver"] and
                identity(args.manifest) == manifest_identity and identity(args.patch) == report["patch"],
                "reviewed controller inputs changed")
        require(git("final-head", ["rev-parse", "HEAD"]).decode("ascii").strip() == args.expected_main,
                "entry source parent changed")
        require(set(git("final-changed-paths", ["diff", "--name-only"]).decode().splitlines()) == NINE and
                git("final-index-diff", ["diff", "--cached", "--name-only"]) == b"",
                "unexpected final tracked changes")
        same_parent("remote-after-entry-adoption")
        report.update(status="CURRENT_ENTRY_CONTINUITY_PASS",
                      entry_report=identity(ENTRY / "report.json"),
                      entry_source_inputs=adopted["source_inputs"], kernel=adopted["kernel"],
                      native_objects=104, original_605_native_inputs_unchanged=True,
                      original_605_native_modes_unchanged=True,
                      completed_campaign_receipts_unchanged=True,
                      current_source_parent=args.expected_main,
                      default_working_tree_selects_runtime104=True,
                      finished_unix_ns=time.time_ns())
        save()
        summary = {key: value for key, value in report.items()
                   if key not in ("commands", "git_commands", "native_source_inputs")}
        pipeline.save(output / "summary.json", summary)
        print(json.dumps(dict(status=report["status"], summary=str(output / "summary.json"),
                              source_parent=args.expected_main, native_objects=104,
                              new_guest_executions=0, actual_git_push=False), sort_keys=True), flush=True)
    except BaseException as error:
        report.update(status="FAIL", error_type=type(error).__name__, error=str(error),
                      finished_unix_ns=time.time_ns())
        save()
        raise


if __name__ == "__main__":
    main()
