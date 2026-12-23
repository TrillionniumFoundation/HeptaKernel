#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/inverse and independent pure-model controls; never compile or load HIA."""
from __future__ import annotations
import argparse
import ctypes  # Initialize standard-library handles before subject-execution audit.
import hashlib
import json
import os
import re
import stat
import sys
import traceback
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path, raw=None):
    path = Path(path)
    raw = path.read_bytes() if raw is None else raw
    return dict(bytes=len(raw), sha256=sha(raw), mode=stat.S_IMODE(path.stat().st_mode))

def dump(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")

EXECUTION_EVENTS = frozenset({
    "subprocess.Popen", "ctypes.dlopen", "os.system", "os.exec",
    "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty",
})

class ExecutionRefused(RuntimeError):
    pass

class InputAudit:
    """Record project path readers used by this isolated source/model process."""
    def __init__(self, root, output):
        self.root, self.output = root.resolve(), output
        self.rows, self.busy = {}, False
        self.execution_attempts = []
        sys.addaudithook(self.hook)

    def hook(self, event, args):
        if event in EXECUTION_EVENTS or event.startswith(("os.exec", "os.spawn", "os.posix_spawn")):
            self.execution_attempts.append(dict(event=event, arguments=[repr(arg) for arg in args]))
            raise ExecutionRefused("Source/model process forbids execution: " + event)
        if self.busy or event != "open" or not args or not isinstance(args[0], (str, bytes, os.PathLike)):
            return
        path = Path(os.fsdecode(args[0])).resolve()
        try:
            relative = path.relative_to(self.root)
        except ValueError:
            return
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else 0
        writing = isinstance(mode, str) and any(c in mode for c in "wax+")
        writing = writing or isinstance(flags, int) and bool(flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND))
        assert not writing, "Source/model control attempted a project write: " + str(relative)
        if not path.is_file():
            return
        self.busy = True
        try:
            raw = path.read_bytes()
            row = identity(path, raw)
            key = relative.as_posix()
            if key in self.rows:
                assert row == self.rows[key]["identity"], "Input changed during reads: " + key
                self.rows[key]["reads"] += 1
            else:
                destination = self.output / "source-snapshots" / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(raw)
                destination.chmod(row["mode"])
                self.rows[key] = dict(identity=row, reads=1)
        finally:
            self.busy = False

    def finish(self):
        self.busy = True
        try:
            for relative, row in self.rows.items():
                path = self.root / relative
                raw = path.read_bytes()
                assert identity(path, raw) == row["identity"], "Final input differs: " + relative
                assert raw == (self.output / "source-snapshots" / relative).read_bytes()
        finally:
            self.busy = False
        assert not self.execution_attempts, "Caught execution refusal cannot qualify as PASS"
        return dict(paths=len(self.rows), reads=sum(row["reads"] for row in self.rows.values()),
                    full_final_reread=True, rows=self.rows)

def expect_rejection(callback, error=ValueError):
    try:
        callback()
    except error:
        return
    raise AssertionError("Expected rejection did not occur")

def mutate_first_constant(body):
    match = re.search(r'\{"value":([0-9]+)\}', body)
    assert match
    return body[:match.start(1)] + str(int(match.group(1)) + 1) + body[match.end(1):]

def run(output, baseline=None):
    output = output.resolve()
    assert not output.exists(), "Output must be fresh"
    assert not output.is_relative_to(ROOT)
    os.umask(0o077)
    output.mkdir(parents=True, mode=0o700)
    report = dict(schema="heptakernel.ext2-regular-fd-stat-owner-v1-source-controls.v1",
                  status="RUNNING", root=str(ROOT), output=str(output), controls=[],
                  qualification=dict(hia_compilations=0, native_loads=0, native_calls=0,
                      guest_executions=0, physical_grants=0, default_runtime_integrated=False,
                      contexts="independent model-established only", old_stack_credit_inherited=False))
    audit = InputAudit(ROOT, output)
    event_path = output / "controls.jsonl"

    def control(name, function):
        with event_path.open("a") as stream:
            stream.write(json.dumps(dict(event="begin", name=name), sort_keys=True) + "\n")
        try:
            result = function()
        except BaseException as error:
            row = dict(name=name, status="FAIL", error=type(error).__name__,
                       message=str(error), traceback=traceback.format_exc())
            report["controls"].append(row)
            with event_path.open("a") as stream:
                stream.write(json.dumps(dict(event="end", **row), sort_keys=True) + "\n")
            raise
        row = dict(name=name, status="PASS", result=result)
        report["controls"].append(row)
        with event_path.open("a") as stream:
            stream.write(json.dumps(dict(event="end", **row), sort_keys=True) + "\n")
        print(json.dumps(row, sort_keys=True), flush=True)
        return result

    try:
        Path(__file__).read_bytes()
        sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
        import author_ext2_regular_fd_stat_owner_v1 as author
        import ext2_regular_fd_stat_owner_v1_reference as reference
        import ext2_regular_fd_stat_owner_v1_cases as cases
        assert cases.reference is reference
        assert reference.previous is cases.previous_cases.reference
        assert reference.owner is reference.previous.owner is cases.owner
        assert reference.oracle.__globals__ is reference.__dict__
        assert cases.selected_cases.__globals__ is cases.__dict__
        report["authorship"] = control("complete-authored-source-and-abi", lambda: author.check(ROOT))
        source = (ROOT / author.SOURCE_REL).read_text()
        old = (ROOT / "src/ext2_dir_fd_stat_owner_v1.hepta").read_text()
        functions = author.prior.functions(source)
        old_functions = author.prior.functions(old)
        added = {name: functions[name] for name in author.NEW_FUNCTIONS}

        def contract():
            abi = json.loads((ROOT / author.ABI_REL).read_bytes())
            assert len(functions) == 125
            assert set(functions) == set(old_functions) | set(author.NEW_FUNCTIONS)
            assert functions[reference.OPEN] == old_functions[reference.OPEN]
            assert functions[reference.INIT] == old_functions[reference.INIT]
            assert tuple(abi["exports"]) == reference.EXPORTS
            assert abi["regular_v1"]["parameters"] == [6, 7, 7]
            assert abi["regular_v1"]["register_words"] == 6
            assert abi["regular_v1"]["effects"] == 14
            assert abi["regular_v1"]["logical_size_inclusive"] == [0, reference.MAX_SIZE]
            assert not abi["regular_v1"]["image_identity_proved"]
            assert abi["composition_delta"]["proposed_five_object"] == dict(objects=5, records=13, relocations=5, exports=8)
            assert abi["composition_delta"]["proposed_six_object"] == dict(objects=6, records=16, relocations=6, exports=10)
            assert not abi["composition_delta"]["old_stack_credit_inherited"]
            return dict(functions=125, original_whole_functions=119, exports=4, imports=2,
                        owner_records=6, object_admission_or_stack_execution=False)
        control("declared-profile-and-composition", contract)

        mutants = {
            "unchanged-directory-open": source.replace(old_functions[reference.OPEN],
                mutate_first_constant(old_functions[reference.OPEN]), 1),
            "unchanged-shape": source.replace(old_functions["dfo_shape"],
                mutate_first_constant(old_functions["dfo_shape"]), 1),
            "kind3-bound-branch": source.replace('regbind_three:u64 = const() {"value":3}',
                                               'regbind_three:u64 = const() {"value":4}', 1),
            "kind3-stat-branch": source.replace('regstat_three:u64 = const() {"value":3}',
                                              'regstat_three:u64 = const() {"value":1}', 1),
            "regular-binding-size": source.replace(functions["drf1_bound_regular"],
                mutate_first_constant(functions["drf1_bound_regular"]), 1),
            "regular-open-body": source.replace(functions[reference.REGULAR_OPEN],
                mutate_first_constant(functions[reference.REGULAR_OPEN]), 1),
            "regular-stat-body": source.replace(functions["drf1_fstat"],
                mutate_first_constant(functions["drf1_fstat"]), 1),
            "export-declaration": source.replace(author.NEW_EXPORTS, author.OLD_EXPORTS, 1),
            "import-declaration": source.replace("import native_ext2_dir_linear(",
                                               "import undeclared_regular_provider(", 1),
        }
        for name, mutant in mutants.items():
            assert mutant != source
            def refuse(mutant=mutant):
                expect_rejection(lambda: author.verify_inverse(mutant, old, added))
                return dict(mutated_source_sha256=sha(mutant.encode()), compiler_executed=False)
            control("source-refusal-" + name, refuse)

        def pin_refusal():
            private = output / "wrong-pinned-source"
            path = private / next(iter(author.PINS))
            path.parent.mkdir(parents=True)
            path.write_bytes(b"not the admitted original source\n")
            expect_rejection(lambda: author.pinned(private))
            return dict(pinned_source_refused=True, original_files_modified=False)
        control("original-pin-refusal", pin_refusal)

        def selected_models():
            names, success, refusal = [], 0, 0
            with (output / "selected-models.jsonl").open("w") as journal:
                for row in cases.selected_cases():
                    actual = cases.check_case(row)
                    names.append(row["name"])
                    success += actual[0] < 1 << 63
                    refusal += actual[0] >= 1 << 63
                    journal.write(json.dumps(dict(name=row["name"], exported=row["exported"],
                        return_value=actual[0], image_sha256=sha(row["image"]),
                        context_before_sha256=sha(row["context"]), context_after_sha256=sha(actual[1]),
                        output_before_sha256=sha(row["output"]), output_after_sha256=sha(actual[2]),
                        origin=row["origin"], expected_metadata=row.get("expected_metadata")),
                        sort_keys=True) + "\n")
            assert len(names) == len(set(names))
            return dict(cases=len(names), success=success, refusal=refusal,
                        actual_native_calls=0, golden_return_and_full_metadata=True)
        report["selected_models"] = control("independent-regular-golden-models", selected_models)

        def legacy_models():
            count = 0
            with (output / "legacy-equivalence.jsonl").open("w") as journal:
                for row in cases.legacy_cases():
                    old_result = reference.previous.expected(row)
                    result = reference.expected(row)
                    assert result == old_result, row["name"]
                    if "expected_return" in row:
                        cases.previous_cases.check_case(row)
                    journal.write(json.dumps(dict(name=row["name"], return_value=result[0],
                        context_sha256=sha(result[1]), output_sha256=sha(result[2]),
                        full_result_equal=True), sort_keys=True) + "\n")
                    count += 1
            assert count == 335
            return dict(cases=count, old_memory_directory_models_complete=True,
                        compared_complete_context_and_output=True, native_credit=0)
        report["legacy_models"] = control("complete-old-model-regression", legacy_models)

        def lifecycle_models():
            previous, images, initial_inodes, names = {}, {}, {}, []
            cleanups, nr5, kind3 = 0, 0, 0
            with (output / "lifecycle-models.jsonl").open("w") as journal:
                for row in cases.lifecycle_traces():
                    flow = row["flow"]
                    if flow in previous:
                        assert row["before_context"] == previous[flow][0]
                        assert row["output"] == previous[flow][1]
                    else:
                        initial_inodes[flow] = reference.owner.decode(row["before_context"][
                            reference.owner.STATE:reference.owner.STATE + reference.owner.STATE_BYTES])["inodes"]
                        images[flow] = sha(row["image"])
                    assert sha(row["image"]) == images[flow]
                    unpatched = bytearray(row["context"])
                    for first, last in ((0, 8), (24, 48)):
                        unpatched[first:last] = row["before_context"][first:last]
                    assert bytes(unpatched) == row["before_context"]
                    actual = (row["expected_return"], row["expected_context"], row["expected_output"])
                    before_state = reference.owner.decode(row["context"][
                        reference.owner.STATE:reference.owner.STATE + reference.owner.STATE_BYTES])
                    after_state = reference.owner.decode(actual[1][
                        reference.owner.STATE:reference.owner.STATE + reference.owner.STATE_BYTES])
                    assert after_state["inodes"] == initial_inodes[flow]
                    for index, (left, right) in enumerate(zip(before_state["ofd"], after_state["ofd"])):
                        if left[1] and not right[1]:
                            at = reference.owner.ROWS + index * 64
                            assert actual[1][at:at + 64] == bytes(64)
                            cleanups += 1
                    if row["exported"] == reference.DISPATCH and reference.owner.get(row["context"]) == 5:
                        nr5 += 1
                        assert actual[1] == row["context"]
                        if actual[0]:
                            assert actual[2] == row["output"]
                        else:
                            fd = reference.owner.get(row["context"], 24) & 0xFFFFFFFF
                            index = before_state["fd"][fd][1] - 1
                            at = reference.owner.ROWS + index * 64
                            typed = reference.owner.get(row["context"], at)
                            inode = reference.owner.get(row["context"], at + 24)
                            size = reference.owner.get(row["context"], at + 32)
                            assert (typed, inode, size) in ((3, 2, 513), (3, 18, (1 << 32) + 513), (2, 2, 1024))
                            expected = dict(st_dev=1, st_ino=inode, st_nlink=3,
                                st_mode=0o100640 if typed == 3 else 0o40751,
                                st_uid=0x1234ABCD, st_gid=0x98761234, st_rdev=0, st_size=size,
                                st_blksize=1024, st_blocks=37, st_atime=2147483647,
                                st_mtime=-2147483648, st_ctime=-1)
                            assert actual[2] == reference.pack_stat(expected) + row["output"][144:]
                            kind3 += typed == 3
                    names.append(row["name"])
                    journal.write(json.dumps(dict(name=row["name"], flow=flow,
                        return_value=actual[0], before_sha256=sha(row["before_context"]),
                        input_sha256=sha(row["context"]), after_sha256=sha(actual[1]),
                        output_before_sha256=sha(row["output"]), output_after_sha256=sha(actual[2]),
                        image_sha256=images[flow], origin=row["origin"]), sort_keys=True) + "\n")
                    previous[flow] = (actual[1], actual[2])
            assert len(names) == 42 and len(previous) == 2 and cleanups >= 5
            return dict(model_steps=len(names), immutable_image_flows=len(previous),
                        complete_row_cleanups=cleanups, nr5_steps=nr5, kind3_successes=kind3,
                        retained_model_results=True, actual_allocation_or_open_calls=0)
        report["lifecycle_models"] = control("independent-model-lifecycle-and-reuse", lifecycle_models)

        def golden_refusals():
            first = next(cases.selected_cases())
            wrong = dict(first, expected_return=7)
            expect_rejection(lambda: cases.check_case(wrong), AssertionError)
            original = next(row for row in cases.selected_cases() if row.get("expected_metadata"))
            wrong = dict(original, expected_metadata=dict(original["expected_metadata"], st_ino=999))
            expect_rejection(lambda: cases.check_case(wrong), AssertionError)
            wrong = dict(first, expected_size=999)
            expect_rejection(lambda: cases.check_case(wrong), AssertionError)
            return dict(synthetic_wrong_golden_observations_rejected=3, native_mutants=0)
        control("golden-observation-refusals", golden_refusals)

        if baseline is not None:
            baseline = baseline.resolve()
            baseline_raw = baseline.read_bytes()
            baseline_document = json.loads(baseline_raw)
            (output / "base-source-copy-receipt.json").write_bytes(baseline_raw)
            def copied_inputs():
                rows = baseline_document["files"]
                assert len(rows) == 319
                for relative, expected in rows.items():
                    path = ROOT / relative
                    assert path.resolve() == Path(expected["copy"]).resolve()
                    got = identity(path)
                    assert got == {key: expected[key] for key in ("bytes", "sha256", "mode")}, relative
                return dict(paths=len(rows), bytes=sum(row["bytes"] for row in rows.values()),
                            receipt=identity(baseline, baseline_raw), original_copied_files_unchanged=True)
            report["baseline"] = control("unchanged-319-copied-inputs", copied_inputs)

        modules = {}
        for name, module in list(sys.modules.items()):
            path = getattr(module, "__file__", None)
            if not path:
                continue
            path = Path(path).resolve()
            if path.is_relative_to(ROOT):
                assert path.suffix == ".py", "Only recorded project Python source may be loaded"
                path.read_bytes()
                modules[name] = path.relative_to(ROOT).as_posix()
        report["project_modules"] = modules
        report["status"] = "PASS"
    except BaseException:
        report["status"] = "FAIL"
        report["failure"] = traceback.format_exc()
        raise
    finally:
        report["execution_observer"] = dict(blocked_event_names=sorted(EXECUTION_EVENTS),
            prefix_guards=["os.exec", "os.spawn", "os.posix_spawn"],
            actual_forbidden_attempts=list(audit.execution_attempts),
            standard_library_initialization_before_observer=True,
            scope="Reviewed source/model Python closure; no claim of arbitrary-Python interception")
        try:
            report["inputs"] = audit.finish()
        except BaseException:
            report["status"] = "FAIL"
            report["input_failure"] = traceback.format_exc()
            raise
        finally:
            report["passed_controls"] = sum(row["status"] == "PASS" for row in report["controls"])
            dump(output / "report.json", report)
            print(json.dumps(dict(status=report["status"], report=str(output / "report.json"),
                                  passed_controls=report["passed_controls"],
                                  qualification=report["qualification"]), sort_keys=True), flush=True)
    return report

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert not sys.flags.optimize and __debug__
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    run(args.output, args.baseline)

if __name__ == "__main__":
    main()
