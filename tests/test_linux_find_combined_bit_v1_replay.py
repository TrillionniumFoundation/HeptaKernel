"""Replay saved observations and reject rehashed evidence defects without execution."""
from __future__ import annotations

import argparse
import copy
import gzip
import json
from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_linux_find_combined_bit_v1_native as subject


class CombinedReplay(unittest.TestCase):
    report = None
    output = None
    outcomes = None

    def setUp(self):
        for guard in (patch.object(subject.ctypes, "CDLL", side_effect=AssertionError("Replay loaded a library")),
                      patch.object(subject.native, "Loaded", side_effect=AssertionError("Replay executed the subject")),
                      patch.object(subject.native, "build", side_effect=AssertionError("Replay compiled the subject")),
                      patch.object(subject, "protected_worker", side_effect=AssertionError("Replay executed a worker"))):
            guard.start()
            self.addCleanup(guard.stop)

    def folder(self, label):
        path = self.output / label
        path.mkdir()
        return path

    def reject(self, label, edit, message, directory=None):
        changed = copy.deepcopy(self.report)
        edit(changed)
        directory = directory or self.folder(label)
        path = directory / "report.json"
        subject.native.save(path, changed)
        with self.assertRaises((ValueError, KeyError, StopIteration)) as caught:
            subject.verify_report(changed)
        self.assertIn(message, str(caught.exception))
        self.outcomes.append(dict(name=label, rejected=True, reason=str(caught.exception),
                                 report=subject.native.identity(path)))

    def test_00_original(self):
        value = subject.verify_report(copy.deepcopy(self.report))
        self.assertEqual(value["status"], "PASS")
        self.assertEqual(value["saved_observations"], 73004)
        self.assertEqual(value["compiled_incorrect_observations"], 8)
        for key in ("new_subject_calls", "new_subject_compiles", "new_library_loads"):
            self.assertIs(type(value[key]), int)
            self.assertEqual(value[key], 0)
        subject.native.save(self.output / "replay.json", value)

    def test_scope(self):
        for key, value in (("guest_executions", 1), ("default_runtime_integrated", True), ("full_linux_acceptance", "PASS")):
            with self.subTest(key=key):
                self.reject("scope-" + key, lambda changed_report: changed_report["scope"].update({key: value}), "Scope promotion")

    def test_text_claim(self):
        self.reject("text-claim-integer", lambda changed_report: changed_report.update(loaded_text_unchanged=1), "Incomplete loaded-text")

    def test_observation_claim(self):
        self.reject("incomplete-roots", lambda changed_report: changed_report["observed"].update(complete_input_roots=False), "Incomplete memory")

    def test_native_count(self):
        self.reject("native-count", lambda changed_report: changed_report.update(native_calls=changed_report["native_calls"] + 1), "Changed native count")

    def test_native_count_type(self):
        self.reject("native-count-float", lambda changed_report: changed_report.update(native_calls=float(changed_report["native_calls"])), "Changed native count")

    def test_oracle_count(self):
        self.reject("oracle-count", lambda changed_report: changed_report.update(linux_oracle_calls=changed_report["linux_oracle_calls"] - 1), "Changed Linux oracle count")

    def test_refusal_count(self):
        self.reject("refusal-count", lambda changed_report: changed_report.update(bounded_refusals=changed_report["bounded_refusals"] - 1), "Changed refusal count")

    def test_protected_count(self):
        self.reject("protected-count", lambda changed_report: changed_report.update(protected_calls=changed_report["protected_calls"] - 1), "Changed protected count")

    def test_missing_control(self):
        self.reject("missing-control", lambda changed_report: changed_report["controls"].pop(), "Missing compiled mutation")

    def test_control_return(self):
        self.reject("control-return", lambda changed_report: changed_report["controls"][0].update(actual=9), "Changed mutation observations")

    def test_control_guard(self):
        self.reject("control-guard", lambda changed_report: changed_report["controls"][0]["roots"][0].update(after_hex="00"), "Changed mutation observations")

    def changed_journal(self, label, change, *, truncate=False, trailing=False):
        directory = self.folder(label)
        target = directory / "observations.jsonl.gz"
        changed = False
        with gzip.open(self.report["journal"]["path"], "rt", encoding="utf-8") as reader, gzip.open(target, "wt", encoding="utf-8", compresslevel=1) as writer:
            for index, line in enumerate(reader):
                if truncate and index == self.report["native_calls"] - 1:
                    changed = True
                    continue
                if changed or truncate or trailing:
                    writer.write(line)
                    continue
                row = json.loads(line)
                if not changed and change(row):
                    changed = True
                    writer.write(subject.encoded(row) + "\n")
                else:
                    writer.write(line)
            if trailing:
                writer.write("{}\n")
                changed = True
        self.assertTrue(changed)
        expected = "Missing native observation" if truncate else "Trailing native observations" if trailing else "Saved complete result/root differs"
        self.reject(label, lambda changed_report: changed_report.update(journal=subject.native.identity(target)), expected, directory)

    def test_changed_result(self):
        def change(row):
            row["result"] += 1
            return True
        self.changed_journal("rehashed-result", change)

    def test_changed_result_type(self):
        def change(row):
            row["result"] = float(row["result"])
            return True
        self.changed_journal("rehashed-result-type", change)

    def test_changed_lhs_guard(self):
        def change(row):
            raw = bytearray.fromhex(row["roots"][0]["after_hex"])
            raw[0] ^= 1
            row["roots"][0]["after_hex"] = raw.hex()
            return True
        self.changed_journal("rehashed-lhs-guard", change)

    def test_changed_rhs_payload(self):
        def change(row):
            raw = bytearray.fromhex(row["roots"][1]["after_hex"])
            raw[32 + row["roots"][1]["alignment"]] ^= 1
            row["roots"][1]["after_hex"] = raw.hex()
            return True
        self.changed_journal("rehashed-rhs-payload", change)

    def test_changed_oracle_guard(self):
        def change(row):
            if row["oracle"] is None:
                return False
            raw = bytearray.fromhex(row["oracle"]["roots"][1]["after_hex"])
            raw[-1] ^= 1
            row["oracle"]["roots"][1]["after_hex"] = raw.hex()
            return True
        self.changed_journal("rehashed-oracle-guard", change)

    def test_removed_oracle_result(self):
        def change(row):
            if row["oracle"] is None:
                return False
            row["oracle"] = None
            return True
        self.changed_journal("rehashed-missing-oracle", change)

    def test_reordered_observation(self):
        def change(row):
            row["index"] = 1
            return True
        self.changed_journal("rehashed-order", change)

    def test_truncated_observations(self):
        self.changed_journal("rehashed-truncated", lambda row: False, truncate=True)

    def test_trailing_observation(self):
        self.changed_journal("rehashed-trailing", lambda row: False, trailing=True)

    def changed_protected(self, kind):
        label = "rehashed-protected-" + kind
        directory = self.folder(label)
        receipt = json.loads(Path(self.report["protected_process"]["path"]).read_bytes())
        output = json.loads(Path(receipt["stdout"]["path"]).read_bytes())
        trace = directory / "protected.jsonl.gz"
        changed = False
        with gzip.open(output["trace"]["path"], "rt", encoding="utf-8") as reader, gzip.open(trace, "wt", encoding="utf-8", compresslevel=1) as writer:
            for line in reader:
                if changed:
                    writer.write(line)
                    continue
                row = json.loads(line)
                if not changed and row["kind"] == kind:
                    if kind == "inaccessible":
                        row["result"] ^= 1
                    elif kind == "alias":
                        row["left"] += 1
                    else:
                        raw = bytearray.fromhex(row["roots"][0]["after_hex"])
                        raw[0] ^= 1
                        row["roots"][0]["after_hex"] = raw.hex()
                    changed = True
                writer.write(subject.encoded(row) + "\n")
        self.assertTrue(changed)
        output["trace"] = subject.native.identity(trace)
        stdout = directory / "protected.stdout"
        subject.native.save(stdout, output)
        receipt["stdout"] = subject.native.identity(stdout)
        receipt["argv"][-1] = str(trace)
        process = directory / "protected-process.json"
        subject.native.save(process, receipt)
        self.reject(label, lambda changed_report: changed_report.update(protected_process=subject.native.identity(process)),
                    "Complete protected observation differs", directory)

    def test_changed_protected_guard(self):
        self.changed_protected("guarded")

    def test_changed_protected_alias(self):
        self.changed_protected("alias")

    def test_changed_protected_inaccessible(self):
        self.changed_protected("inaccessible")

    def test_changed_protected_prefix(self):
        self.changed_protected("skipped-prefix")

    def test_changed_protected_padding(self):
        self.changed_protected("unused-padding")

    def test_rehashed_stack(self):
        directory = self.folder("rehashed-stack")
        built = json.loads(Path(self.report["build_report"]["path"]).read_bytes())
        first = next(iter(built["stack"].values()))
        first["body_bytes"] += 8
        first["required_stack_bytes"] += 24
        path = directory / "build-report.json"
        subject.native.save(path, built)
        self.reject("rehashed-stack", lambda changed_report: changed_report.update(build_report=subject.native.identity(path)),
                    "Saved stack differs from ELF reconstruction", directory)

    def changed_oracle_library(self, label, transform):
        directory = self.folder(label)
        original = self.report["linux_reference"]["variants"]["32"]
        changed = directory / "oracle.so"
        changed.write_bytes(transform(Path(original["library"]["path"]).read_bytes()))

        def edit(changed_report):
            variant = changed_report["linux_reference"]["variants"]["32"]
            variant["library"] = subject.native.identity(changed)
            variant["argv"] = subject.oracle_command(variant["compiler"]["path"], str(changed), variant["source"]["path"])

        self.reject(label, edit, "C oracle ELF admission failed", directory)

    def test_rehashed_non_elf_oracle(self):
        self.changed_oracle_library("rehashed-oracle-text", lambda unused: b"freshly hashed text is not an oracle library\n")

    def test_rehashed_wrong_export_oracle(self):
        foreign = Path(self.report["linux_reference"]["variants"]["64"]["library"]["path"])
        self.changed_oracle_library("rehashed-oracle-wrong-exports", lambda unused: foreign.read_bytes())

    def test_rehashed_wrong_elf_type(self):
        def change(raw):
            changed = bytearray(raw)
            struct.pack_into("<H", changed, 16, 1)
            return changed
        self.changed_oracle_library("rehashed-oracle-et-rel", change)

    def test_rehashed_wrong_machine(self):
        def change(raw):
            changed = bytearray(raw)
            struct.pack_into("<H", changed, 18, 3)
            return changed
        self.changed_oracle_library("rehashed-oracle-wrong-machine", change)

    def test_rehashed_non_callable_export(self):
        def change(raw):
            parsed = subject.native.elf(raw)
            symbols = parsed["sections"][".dynsym"]
            strings = parsed["sections"][".dynstr"]["data"]
            changed = bytearray(raw)
            for position in range(0, symbols["size"], 24):
                name_offset = struct.unpack_from("<I", symbols["data"], position)[0]
                name = strings[name_offset:strings.index(b"\0", name_offset)].decode()
                if name == "oracle32_and":
                    changed[symbols["offset"] + position + 4] = 17
                    return changed
            raise AssertionError("Expected oracle dynamic symbol is missing")
        self.changed_oracle_library("rehashed-oracle-object-export", change)

    def test_rehashed_absent_program_headers(self):
        def change(raw):
            changed = bytearray(raw)
            struct.pack_into("<H", changed, 56, 0)
            return changed
        self.changed_oracle_library("rehashed-oracle-no-program-headers", change)

    def test_rehashed_non_executable_load(self):
        def change(raw):
            changed = bytearray(raw)
            program_offset = struct.unpack_from("<Q", raw, 32)[0]
            program_stride, program_count = struct.unpack_from("<HH", raw, 54)
            for index in range(program_count):
                entry_offset = program_offset + index * program_stride
                segment_type, flags = struct.unpack_from("<II", raw, entry_offset)
                if segment_type == 1 and flags & 1:
                    struct.pack_into("<I", changed, entry_offset + 4, flags & ~1)
                    return changed
            raise AssertionError("Expected executable PT_LOAD is missing")
        self.changed_oracle_library("rehashed-oracle-non-executable-load", change)

    def test_rehashed_null_dynamic_symtab(self):
        def change(raw):
            changed = bytearray(raw)
            dynamic = subject.native.elf(raw)["sections"][".dynamic"]
            for position in range(0, dynamic["size"], 16):
                tag = struct.unpack_from("<q", dynamic["data"], position)[0]
                if tag == 6:
                    struct.pack_into("<Q", changed, dynamic["offset"] + position + 8, 0)
                    return changed
            raise AssertionError("Expected DT_SYMTAB is missing")
        self.changed_oracle_library("rehashed-oracle-null-dynamic-symtab", change)

    def test_changed_snapshot(self):
        directory = self.folder("changed-source-snapshot")
        snapshot = directory / "source"
        for name in self.report["source_inputs"]:
            target = snapshot / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((Path(self.report["source_snapshot"]) / name).read_bytes())
        source = snapshot / "src/linux_find_combined_bit_v1.hepta"
        source.write_bytes(source.read_bytes() + b"\n")
        self.reject("changed-source-snapshot", lambda changed_report: changed_report.update(source_snapshot=str(snapshot)),
                    "Source snapshot differs", directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    CombinedReplay.report = json.loads(args.report.read_bytes())
    CombinedReplay.output, CombinedReplay.outcomes = output, []
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CombinedReplay))
    report = dict(schema="heptakernel.linux-find-combined-bit-v1-replay-controls.v1",
                  status="PASS" if result.wasSuccessful() else "FAIL", runner=subject.native.identity(__file__),
                  source_report=subject.native.identity(args.report), tests_run=result.testsRun,
                  failures=len(result.failures), errors=len(result.errors), rejections=CombinedReplay.outcomes,
                  new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)
    if (output / "replay.json").exists():
        report["replay"] = subject.native.identity(output / "replay.json")
    subject.native.save(output / "report.json", report)
    print(subject.encoded(dict(status=report["status"], tests_run=result.testsRun, rejected=len(CombinedReplay.outcomes),
                               new_subject_calls=0, new_subject_compiles=0, new_library_loads=0)))
    raise SystemExit(not result.wasSuccessful())


if __name__ == "__main__":
    main()
