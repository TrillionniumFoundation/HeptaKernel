"""Pure adapter/model controls; no generic runner import or native execution.

A separately reviewed observer supplies project paths, a private bytecode prefix
and a fresh output. EVIDENCE retains exact Python integers and complete buffers.
"""
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import linux_clocksource_cyc2ns_native_cases as adapter
import linux_clocksource_cyc2ns_v1_cases as original
import linux_clocksource_cyc2ns_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path(os.environ["HEPTA_CYC2NS_ADAPTER_OUTPUT"])
assert OUTPUT.is_absolute() and OUTPUT.resolve() == OUTPUT and OUTPUT.is_dir()
MASK = (1 << 64) - 1
EINVAL = (1 << 64) - 22
EVIDENCE = {"vectors": [], "facts": {}, "pin_refusals": []}
ABI = "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json"
AUTHOR = "tools/author_linux_clocksource_cyc2ns_v1.py"
ADAPTER = "tests/linux_clocksource_cyc2ns_native_cases.py"
MODEL_IDENTITIES = {
    "tests/linux_clocksource_cyc2ns_v1_cases.py":
        (2777, "91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9",
         "ac782f53bba52ea87aa9e17e00136189eead2cd7"),
    "tests/linux_clocksource_cyc2ns_v1_reference.py":
        (1494, "c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531",
         "2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3"),
}

def identity(raw):
    return (len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def encoded(args):
    return [{"word": value} if type(value) is int else {"hex": bytes(value).hex()}
            for value in args]

def case(cycles=MASK, mult=1, shift=0, length=8):
    return {"id": "literal", "entry": reference.EXPORTS[0],
            "args": (cycles, mult, shift, bytearray(b"\xa5" * length)),
            "output_index": 3, "origin": "independent-adapter-control"}

class ClocksourceCyc2nsNativeAdapterTests(unittest.TestCase):
    def test_exact_export_and_five_word_abi(self):
        abi = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(abi["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (1, 0, []))
        export, = abi["exports"]
        self.assertEqual(tuple(adapter.EXPORTS), tuple(reference.EXPORTS))
        self.assertEqual(tuple(adapter.EXPORTS), (export["name"],))
        self.assertEqual(export["parameter_codes"], [1, 1, 1, 7])
        self.assertEqual(export["parameters"],
                         ["cycles:u64", "raw_mult:u64", "raw_shift:u64", "output:mutbuf"])
        self.assertEqual((export["result_code"], export["result"], export["effect_mask"],
                          export["metadata_contract"], export["scalar_register_words"]),
                         (1, "u64", 12, 1, 5))
        self.assertEqual(sum(1 if kind == 1 else 2 for kind in export["parameter_codes"]), 5)
        EVIDENCE["facts"]["ordinary_record"] = [
            export["name"], 2, [1, 1, 1, 7], 1, 12, 5, 0, 1]

    def test_full_original_corpus_is_cloned_without_changes(self):
        left, right = original.selected_cases(), adapter.selected_cases()
        self.assertEqual((len(left), len(right)), (4964, 4964))
        self.assertEqual(left, right)
        self.assertEqual(len({row["id"] for row in right}), 4964)
        for initial, copied in zip(left, right):
            self.assertIsNot(initial, copied)
            self.assertEqual(set(initial), set(copied))
            self.assertEqual(initial["args"][:3], copied["args"][:3])
            self.assertIs(type(copied["args"][3]), bytearray)
            self.assertIsNot(initial["args"][3], copied["args"][3])
        right[0]["args"][3][0] ^= 1
        self.assertNotEqual(right[0]["args"][3], left[0]["args"][3])
        self.assertEqual(adapter.selected_cases(), left)
        EVIDENCE["facts"]["original_corpus_unique_rows"] = 4964

    def test_complete_model_matrix_and_inputs_remain_independent(self):
        evidence = []
        for row in adapter.selected_cases():
            before = encoded(row["args"])
            actual = adapter.expected(row)
            self.assertEqual(actual, reference.expected(row))
            self.assertEqual(encoded(row["args"]), before)
            self.assertEqual(actual[1][:3], row["args"][:3])
            self.assertIsNot(actual[1][3], row["args"][3])
            evidence.append({"id": row["id"], "entry": row["entry"], "origin": row["origin"],
                             "arguments_before": before, "return_u64": actual[0],
                             "arguments_after": encoded(actual[1])})
        self.assertEqual(len(evidence), 4964)
        EVIDENCE["vectors"][:] = evidence
        EVIDENCE["facts"]["no_native_qualification_credit"] = True

    def test_clone_arguments_preserves_scalars_and_owns_buffer(self):
        for payload in (b"abcdefgh", bytearray(b"abcdefgh"), memoryview(b"abcdefgh")):
            args = (MASK, (1 << 63) + 1, (1 << 32) + 63, payload)
            copy = adapter.clone_args(args)
            self.assertEqual(copy[:3], args[:3])
            self.assertEqual(bytes(copy[3]), b"abcdefgh")
            self.assertIs(type(copy[3]), bytearray)
            copy[3][0] ^= 255
            self.assertEqual(bytes(payload), b"abcdefgh")

    def test_signed_result_bits_remain_success_data(self):
        raw = case()
        result, args = adapter.expected(raw)
        self.assertEqual(result, 0)
        self.assertEqual(bytes(args[3]), b"\xff" * 8)
        self.assertEqual(reference.signed_result(int.from_bytes(args[3], "little")), -1)
        bad = case(length=7)
        code, unchanged = adapter.expected(bad)
        self.assertEqual(code, EINVAL)
        self.assertEqual(unchanged, bad["args"])
        self.assertEqual(bytes(raw["args"][3]), b"\xa5" * 8)

    def test_raw_high32_words_are_not_normalized_by_adapter(self):
        lows = ((0, 0), (1, 0), (3, 31), (MASK & 0xffffffff, 63), (2, 64))
        highs = (0, 1 << 32, 1 << 63, ((1 << 32) - 1) << 32)
        for mult, shift in lows:
            expected = adapter.expected(case(mult=mult, shift=shift))
            for hm in highs:
                for hs in highs:
                    aliased = case(mult=mult + hm, shift=shift + hs)
                    result, args = adapter.expected(aliased)
                    self.assertEqual((result, bytes(args[3])), (expected[0], bytes(expected[1][3])))
                    self.assertEqual(args[:3], aliased["args"][:3])
                    self.assertEqual(aliased["args"][1:3], (mult + hm, shift + hs))
        for row in adapter.selected_cases():
            self.assertTrue(all(type(word) is int and 0 <= word <= MASK for word in row["args"][:3]))

    def test_eight_alignment_plan_and_full_span_budget(self):
        rows = adapter.selected_cases()
        alignments = adapter.PLANNED_ALIGNMENTS
        self.assertEqual(alignments, tuple(range(8)))
        self.assertEqual(sum(len(row["args"][3]) for row in rows), 40528)
        counts = Counter(adapter.expected(row)[0] for row in rows)
        self.assertEqual(dict(counts), {0: 4750, EINVAL: 214})
        calls = len(rows) * len(alignments)
        spans = sum(32 + alignment + len(row["args"][3]) + 32
                    for alignment in alignments for row in rows)
        self.assertEqual(calls, 39712)
        self.assertEqual(spans, 3004784)
        EVIDENCE["facts"]["future_native_plan_only"] = {
            "alignments": list(alignments), "calls": calls, "journal_events": calls * 2,
            "physical_roots": calls, "successful_calls": 38000, "errno_calls": 1712,
            "complete_root_guard_bytes_compared": spans,
            "actual_native_calls_in_source_controls": 0}

    def test_every_refusal_keeps_the_complete_output(self):
        errors = 0
        for row in adapter.selected_cases():
            status, expected = adapter.expected(row)
            if status != 0:
                errors += 1
                self.assertEqual(status, EINVAL)
                self.assertEqual(expected, row["args"])
                self.assertEqual(bytes(expected[3]), bytes(row["args"][3]))
        self.assertEqual(errors, 214)
        for length in original.LENGTHS:
            row = case(shift=MASK, length=length)
            status, expected = adapter.expected(row)
            self.assertEqual(status, EINVAL)
            self.assertEqual(expected, row["args"])

    def test_complete_thirteen_data_pins_equal_original_author(self):
        tree = ast.parse((ROOT / AUTHOR).read_bytes())
        assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "PINS"
                               for target in node.targets)]
        self.assertEqual(len(assignments), 1)
        value = assignments[0].value
        self.assertIsInstance(value, ast.Call)
        self.assertEqual(len(value.args), 1)
        self.assertIsInstance(value.args[0], ast.Constant)
        self.assertIs(type(value.args[0].value), str)
        pins = json.loads(value.args[0].value)
        self.assertEqual(tuple(pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(pins), 13)
        expected_paths = {ROOT / pin["path"] for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component="clocksource_cyc2ns"), expected_paths)
        for relative, expected_identity in MODEL_IDENTITIES.items():
            self.assertEqual(identity((ROOT / relative).read_bytes()), expected_identity)
            self.assertEqual(stat.S_IMODE((ROOT / relative).stat().st_mode), 0o644)
        EVIDENCE["facts"]["explicit_data_pin_paths"] = sorted(pin["path"] for pin in pins)

    def test_other_components_take_empty_branch_before_any_io(self):
        class InvalidRoot:
            def __fspath__(self):
                raise AssertionError("other component must not convert or read this root")
        for name in ("values", "arithmetic", "timeval", "calendar", "predicates", "jiffies",
                     "ktime", "ktime_scalars", "ktime_order", "ktime_set", "ktime_add_safe",
                     "ktime_delta", "clocksource_delta", "unknown"):
            self.assertEqual(adapter.author_data_paths(InvalidRoot(), component=name), set())

    def test_pin_byte_hash_git_size_and_mode_failures_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="cyc2ns-pin-control-", dir=OUTPUT) as directory:
            root = Path(directory).resolve()
            path = root / "input.bin"
            raw = b"cyc2ns-source-data\n"
            path.write_bytes(raw)
            path.chmod(0o644)
            length, sha, git = identity(raw)
            pin = {"path": "input.bin", "bytes": length, "sha256": sha,
                   "git_blob": git, "mode": 0o644}
            self.assertEqual(adapter._checked_pin(root, pin), path)
            for key, changed in (("bytes", length + 1), ("sha256", "0" * 64),
                                 ("git_blob", "0" * 40), ("mode", 0o600)):
                with self.assertRaises(AssertionError):
                    adapter._checked_pin(root, {**pin, key: changed})
                EVIDENCE["pin_refusals"].append(key)
            path.write_bytes(raw[:-1] + b"!")
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, pin)
            EVIDENCE["pin_refusals"].append("changed-original-byte")

    def test_noncanonical_paths_and_nonregular_data_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="cyc2ns-path-control-", dir=OUTPUT) as directory:
            root = Path(directory).resolve()
            actual = root / "input.bin"
            actual.write_bytes(b"x")
            actual.chmod(0o644)
            length, sha, git = identity(b"x")
            pin = {"path": "input.bin", "bytes": length, "sha256": sha,
                   "git_blob": git, "mode": 0o644}
            for invalid in (str(actual), "../input.bin"):
                with self.assertRaises(AssertionError):
                    adapter._checked_pin(root, {**pin, "path": invalid})
            (root / "link.bin").symlink_to(actual)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": "link.bin"})
            (root / "directory").mkdir()
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": "directory"})
        EVIDENCE["pin_refusals"].extend(("absolute", "parent-escape", "symlink", "directory"))

    def test_adapter_imports_and_expected_route_have_no_machine_dependency(self):
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module)
        self.assertEqual(names, {"__future__", "hashlib", "json", "pathlib", "stat",
                                "linux_clocksource_cyc2ns_v1_cases",
                                "linux_clocksource_cyc2ns_v1_reference"})
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(set(functions), {"clone_args", "selected_cases", "expected",
                                         "_checked_pin", "author_data_paths"})
        route = functions["expected"].body
        self.assertEqual(len(route), 2)
        self.assertIsInstance(route[1], ast.Return)
        self.assertEqual(ast.unparse(route[1].value), "source_reference.expected(case)")
        forbidden = {"eval", "exec", "__import__", "compile", "CDLL", "Popen", "system"}
        calls = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(calls & forbidden)

    def test_outside_python_interface_is_not_counted_as_native_errno(self):
        row = case()
        mutations = [{**row, "entry": "different_entry"}, {**row, "output_index": None},
                     {**row, "args": row["args"][:3]}]
        for word in (-1, 1 << 64, True):
            mutations.append({**row, "args": (word, *row["args"][1:])})
        mutations.append({**row, "args": (*row["args"][:3], 8)})
        for mutated in mutations:
            with self.assertRaises(ValueError):
                adapter.expected(mutated)
        EVIDENCE["facts"]["python_interface_refusals_are_separate_from_4964_native_plan"] = len(mutations)

if __name__ == "__main__":
    unittest.main()
