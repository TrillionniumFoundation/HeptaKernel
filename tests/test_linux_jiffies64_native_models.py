"""Check the named-corpus adapter without compiler or native execution."""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import linux_jiffies64_native_cases as adapter
import linux_jiffies64_v1_cases as original_cases
import linux_jiffies64_v1_reference as reference

ORIGINAL_CORPUS_SHA256 = "2ca75378a13cc20b696edecc33f7b859f607248503e5e2af4e500436bad745fd"
INPUTS = (
    "tests/linux_jiffies64_v1_reference.py",
    "tests/linux_jiffies64_v1_cases.py",
    "tests/linux_jiffies64_native_cases.py",
    "tests/test_linux_jiffies64_native_models.py",
    "compatibility/native-linux-jiffies64-v1-abi.json",
)


class AdapterControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.originals = original_cases.cases()
        cls.adapted = list(adapter.selected_cases())

    def test_every_original_name_is_preserved_once_in_original_order(self):
        raw = json.dumps(self.originals, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), ORIGINAL_CORPUS_SHA256)
        self.assertEqual(len(self.adapted), 7488)
        self.assertEqual([case["id"] for case in self.adapted], [row["name"] for row in self.originals])
        self.assertEqual(len({case["id"] for case in self.adapted}), 7488)
        self.assertEqual(len({(case["entry"], case["args"]) for case in self.adapted}), 7456)
        self.assertEqual(sum(case["id"].startswith("antipodal-") for case in self.adapted), 64)

    def test_full_word_arguments_and_export_mapping_are_unchanged(self):
        words = 0
        for original, case in zip(self.originals, self.adapted):
            self.assertEqual(set(case), {"id", "entry", "args", "output_index"})
            self.assertEqual(case["entry"], f"native_linux_{original['operation']}_v1")
            self.assertIs(type(case["args"]), tuple)
            self.assertEqual(case["args"], tuple(original["arguments"]))
            self.assertIsNone(case["output_index"])
            for value in case["args"]:
                self.assertIs(type(value), int)
                self.assertTrue(0 <= value < (1 << 64))
                words += 1
        self.assertEqual(words, 19328)
        self.assertEqual(self.originals, original_cases.cases())

    def test_expected_is_exact_canonical_integer_reference_truth(self):
        true_count = 0
        for original, case in zip(self.originals, self.adapted):
            result, args = adapter.expected(case)
            self.assertIs(type(result), int)
            self.assertIn(result, (0, 1))
            self.assertEqual(result, int(reference.evaluate(original["operation"], *original["arguments"])))
            self.assertEqual(result, int(original["expected"]))
            self.assertEqual(args, case["args"])
            true_count += result
        self.assertEqual(true_count, 2605)
        self.assertEqual(len(self.adapted) - true_count, 4883)

    def test_clone_preserves_high_words_and_rejects_non_word_values(self):
        source = [0, 1 << 32, (1 << 63) + 1, (1 << 64) - 1]
        cloned = adapter.clone_args(source)
        self.assertIs(type(cloned), tuple)
        self.assertEqual(cloned, tuple(source))
        source[0] = 1
        self.assertEqual(cloned[0], 0)
        for invalid in (-1, 1 << 64, True, False, 1.0, "1", None):
            with self.assertRaises(ValueError):
                adapter.clone_args((invalid,))

    def test_adapter_checks_arity_entry_and_output_shape_without_errno_remapping(self):
        for entry, arguments in (("unknown", (0, 0)), (adapter.EXPORTS[0], (0,)),
                                 (adapter.EXPORTS[-1], (0, 0))):
            with self.assertRaises(ValueError):
                adapter.evaluate(entry, *arguments)
        case = dict(self.adapted[0], output_index=0)
        with self.assertRaises(ValueError):
            adapter.expected(case)
        self.adapted[0]["id"] = "local-mutation"
        self.assertEqual(next(adapter.selected_cases())["id"], self.originals[0]["name"])
        self.adapted[0]["id"] = self.originals[0]["name"]

    def test_adapter_matches_existing_bool_abi_and_summary(self):
        abi = json.loads((ROOT / "compatibility/native-linux-jiffies64-v1-abi.json").read_bytes())
        self.assertEqual(abi["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), adapter.EXPORTS)
        for row in abi["exports"]:
            operation = adapter.ENTRY_TO_OPERATION[row["name"]]
            self.assertEqual(row["linux_macro"], operation)
            self.assertEqual(row["parameter_codes"], [1] * reference.ARITIES[operation])
            self.assertEqual(row["result_code"], 5)
            self.assertEqual(row["canonical_result_values"], [0, 1])
            self.assertEqual(row["metadata_contract"], 1)
            self.assertEqual(row["effect_mask"], 0)
        summary = adapter.corpus_summary()
        self.assertEqual(summary["vectors"], summary["unique_case_ids"])
        self.assertEqual(summary["vectors"], 7488)
        self.assertEqual(summary["unique_entry_argument_vectors"], 7456)
        self.assertEqual(summary["parameter_words"], 19328)
        self.assertEqual(summary["original_categories"], original_cases.summary()["categories"])
        self.assertEqual({entry: row["vectors"] for entry, row in summary["exports"].items()},
                         {adapter.OPERATION_TO_ENTRY[op]: count
                          for op, count in original_cases.summary()["operations"].items()})


def identity(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode and not sys.flags.optimize):
        raise SystemExit("run adapter controls with python3 -I -S -B")
    output = options.output
    if not output.is_absolute() or output.resolve() != output or output.is_relative_to(ROOT):
        raise SystemExit("output must be an absolute resolved fresh path outside the checkout")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    before = {name: identity(ROOT / name) for name in INPUTS}
    for name, row in before.items():
        destination = output / "inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((ROOT / name).read_bytes())
        destination.chmod(row["mode"])
    forbidden = []

    def audit(event, args):
        if event.startswith("ctypes.") or event in {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn"}:
            forbidden.append(event)
            raise RuntimeError("execution forbidden in adapter controls: " + event)

    sys.addaudithook(audit)
    stream = io.StringIO()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AdapterControls)
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    log = stream.getvalue()
    (output / "controls.stderr.log").write_text(log)
    sys.stderr.write(log)
    after = {name: identity(ROOT / name) for name in INPUTS}
    okay = result.wasSuccessful() and before == after and not forbidden
    report = {"schema": "heptakernel.linux-jiffies64-native-adapter-controls.v1",
              "status": "PASS" if okay else "FAIL", "tests": result.testsRun,
              "argv": sys.orig_argv, "cwd": str(Path.cwd()), "inputs_before": before,
              "inputs_after": after, "protected_inputs_unchanged": before == after,
              "corpus": adapter.corpus_summary(), "forbidden_execution_events": forbidden,
              "hia_compiler_calls": 0, "hia_subject_calls": 0, "c_compiler_calls": 0,
              "c_reference_calls": 0, "guest_runs": 0, "full_linux_acceptance": "HOLD"}
    (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({key: report[key] for key in ("status", "tests", "protected_inputs_unchanged",
                                                 "forbidden_execution_events")}, sort_keys=True))
    raise SystemExit(0 if okay else 1)


if __name__ == "__main__":
    main()
