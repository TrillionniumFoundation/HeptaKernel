"""Pure data controls for the immutable clocksource limits native-case adapter.

No generic runner, HIA interpreter, compiler or machine subject is imported.
A separately reviewed outer observer provides this module's output directory.
"""
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import unittest
import linux_clocksource_limits_native_cases as adapter
import linux_clocksource_limits_v1_cases as original
import linux_clocksource_limits_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path(os.environ["HEPTA_CLOCK_LIMITS_ADAPTER_OUTPUT"])
assert OUTPUT.is_absolute() and OUTPUT.resolve() == OUTPUT and OUTPUT.is_dir()
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EINVAL = (1 << 64) - 22
EVIDENCE = {"vectors": [], "facts": {}, "pin_refusals": [], "python_refusals": []}
ABI = "compatibility/native-linux-clocksource-limits-v1-abi.json"
AUTHOR = "tools/author_linux_clocksource_limits_v1.py"
ADAPTER = "tests/linux_clocksource_limits_native_cases.py"
MODEL_IDENTITIES = {
    "tests/linux_clocksource_limits_v1_cases.py":
        (2602, "565b1bc42228526fba7995a5cd6fb0f53b92ac453759fc4bb428b63a9082d448",
         "e7ed52db68a0142d25b636f097f249b0cdc46ee8"),
    "tests/linux_clocksource_limits_v1_reference.py":
        (1457, "e5d8cfa4699f5dc315aac5d9523c5ba8030056441eef145171d9f754db371b9e",
         "bfabfdb9ba3060fb8710adf17125cb7ff2f07adb"),
}
ENTRY_COUNTS = {reference.ADJUST: 33, reference.RAW_DELTA: 209,
                reference.MAX_NSECS: 4668}

def identity(raw):
    return (len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def encoded(args):
    return [{"word": value} if type(value) is int else {"hex": bytes(value).hex()}
            for value in args]

def case(mult=1, shift=0, adjustment=0, mask=MASK, length=16):
    return {"id": "independent-literal", "entry": reference.MAX_NSECS,
            "args": [mult, shift, adjustment, mask, bytearray(b"\xa5" * length)],
            "output_index": 4, "origin": "independent-adapter-control"}

class ClocksourceLimitsNativeAdapterTests(unittest.TestCase):
    def test_exact_three_exports_mixed_scalar_view_abi(self):
        abi = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(abi["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (3, 0, []))
        self.assertEqual(adapter.EXPORTS,
                         (reference.ADJUST, reference.RAW_DELTA, reference.MAX_NSECS))
        wanted = (
            (reference.ADJUST, [1], ["raw_mult:u64"], 8, 1),
            (reference.RAW_DELTA, [1], ["mask:u64"], 8, 1),
            (reference.MAX_NSECS, [1, 1, 1, 1, 7],
             ["raw_mult:u64", "raw_shift:u64", "raw_maxadj:u64",
              "mask:u64", "output:mutbuf"], 12, 6),
        )
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), adapter.EXPORTS)
        records = []
        for row, (name, codes, names, effect, words) in zip(abi["exports"], wanted):
            self.assertEqual(row["name"], name)
            self.assertEqual(row["parameter_codes"], codes)
            self.assertEqual(row["parameters"], names)
            self.assertEqual((row["result_code"], row["result"],
                              row["effect_mask"], row["metadata_contract"],
                              row["scalar_register_words"]),
                             (1, "u64", effect, 1, words))
            self.assertEqual(sum(2 if code == 7 else 1 for code in codes), words)
            records.append([name, 2, codes, 1, effect, words, 0, 1])
        self.assertEqual(abi["source_counts"], {"functions": 4, "blocks": 14, "instructions": 150})
        self.assertEqual(abi["output"]["bytes"], 16)
        self.assertEqual(abi["output"]["layout"], [
            {"bytes": 8, "name": "max_nsecs", "offset": 0},
            {"bytes": 8, "name": "max_cycles", "offset": 8}])
        self.assertEqual(32 + 320 * len(records), 992)
        self.assertEqual(abi["linux_reference"]["lock"],
                         "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json")
        EVIDENCE["facts"]["ordinary_records"] = records
        EVIDENCE["facts"]["one_object_three_records_metadata_bytes"] = 992

    def test_full_original_corpus_labels_order_fields_and_ownership(self):
        left, right = original.selected_cases(), adapter.selected_cases()
        self.assertEqual((len(left), len(right)), (4910, 4910))
        self.assertEqual(left, right)
        self.assertEqual(len({row["id"] for row in right}), 4910)
        self.assertEqual(dict(Counter(row["entry"] for row in right)), ENTRY_COUNTS)
        for initial, copied in zip(left, right):
            self.assertIsNot(initial, copied)
            self.assertIsNot(initial["args"], copied["args"])
            self.assertEqual(set(copied), {"id", "entry", "args", "origin", "output_index"})
            self.assertIs(type(copied["args"]), list)
            if copied["entry"] == reference.MAX_NSECS:
                self.assertEqual(copied["output_index"], 4)
                self.assertEqual(len(copied["args"]), 5)
                self.assertEqual(copied["args"][:4], initial["args"][:4])
                self.assertIs(type(copied["args"][4]), bytearray)
                self.assertIsNot(copied["args"][4], initial["args"][4])
            else:
                self.assertIsNone(copied["output_index"])
                self.assertEqual(len(copied["args"]), 1)
        right[0]["args"][4][0] ^= 1
        self.assertNotEqual(right[0]["args"][4], left[0]["args"][4])
        self.assertEqual(adapter.selected_cases(), left)
        stimuli = [json.dumps([row["entry"], encoded(row["args"])], sort_keys=True)
                   for row in left]
        self.assertLess(len(set(stimuli)), len(left))
        EVIDENCE["facts"]["original_corpus"] = {
            "rows": 4910, "unique_labels": 4910, "entry_counts": ENTRY_COUNTS,
            "duplicate_stimulus_rows_retained": len(left) - len(set(stimuli))}

    def test_complete_original_model_matrix_and_all_input_bytes_preserved(self):
        observations = []
        for row in adapter.selected_cases():
            before = encoded(row["args"])
            wanted = reference.expected(row)
            actual = adapter.expected(row)
            self.assertEqual(actual, wanted)
            self.assertEqual(encoded(row["args"]), before)
            result, after = actual
            self.assertIs(type(result), int)
            self.assertTrue(0 <= result <= MASK)
            self.assertIs(type(after), list)
            self.assertIsNot(after, row["args"])
            if row["entry"] == reference.MAX_NSECS:
                self.assertEqual(after[:4], row["args"][:4])
                self.assertIs(type(after[4]), bytes)
                self.assertEqual(len(after[4]), len(row["args"][4]))
                self.assertIn(result, (0, EINVAL))
                if result == EINVAL:
                    self.assertEqual(encoded(after), before)
            else:
                self.assertEqual(after, row["args"])
            observations.append({"id": row["id"], "entry": row["entry"], "origin": row["origin"],
                                 "output_index": row["output_index"],
                                 "arguments_before": before, "return_u64": result,
                                 "arguments_after": encoded(after)})
        self.assertEqual(len(observations), 4910)
        EVIDENCE["vectors"][:] = observations
        EVIDENCE["facts"]["actual_native_calls_in_source_controls"] = 0

    def test_clone_preserves_complete_scalar_and_view_carriers(self):
        for value in (0, 1, U32, 1 << 32, 1 << 63, MASK):
            for args in ([value], (value,)):
                result = adapter.clone_args(args)
                self.assertEqual(result, [value])
                self.assertIs(type(result), list)
                self.assertIsNot(result, args)
        for payload in (b"abcdefghijklmnop", bytearray(b"abcdefghijklmnop"),
                        memoryview(b"abcdefghijklmnop")):
            args = [MASK, (1 << 63) + 1, (1 << 32) + 63, MASK - 1, payload]
            copied = adapter.clone_args(args)
            self.assertEqual(copied[:4], args[:4])
            self.assertEqual(bytes(copied[4]), b"abcdefghijklmnop")
            self.assertIs(type(copied[4]), bytearray)
            copied[4][0] ^= 255
            self.assertEqual(bytes(payload), b"abcdefghijklmnop")

    def test_scalar_return_words_are_values_without_errno_or_signed_coercion(self):
        rows = (
            (reference.ADJUST, 0, 0),
            (reference.ADJUST, U32, 472446402),
            (reference.ADJUST, 1 << 32, 0),
            (reference.ADJUST, MASK, 472446402),
            (reference.RAW_DELTA, 0, 0),
            (reference.RAW_DELTA, 1, 0),
            (reference.RAW_DELTA, 7, 4),
            (reference.RAW_DELTA, 8, 7),
            (reference.RAW_DELTA, 1 << 63, 8070450532247928832),
            (reference.RAW_DELTA, MASK, 16140901064495857661),
        )
        for entry, argument, wanted in rows:
            row = {"id": "scalar-literal", "entry": entry, "args": [argument],
                   "origin": "literal", "output_index": None}
            result, after = adapter.expected(row)
            self.assertIs(type(result), int)
            self.assertEqual((result, after), (wanted, [argument]))
            self.assertEqual(row["args"], [argument])
        self.assertGreater(rows[-1][2], (1 << 63) - 1)
        EVIDENCE["facts"]["scalar_values_never_classified_as_errno"] = len(rows)

    def test_complete_two_u64_output_literals_and_status_are_separate(self):
        literals = (
            ((1, 0, 0, MASK), (9223372036854775807, MASK)),
            ((1, 1, 0, MASK), (4611686018427387903, MASK)),
            ((1, 63, 0, MASK), (0, MASK)),
            ((1, 0, 0, 0), (0, 0)),
            ((100, 1, 11, 7), (155, 7)),
            ((0, 0, 1, 7), (15032385532, 7)),
            ((U32, 0, 2, 7), (15032385525, 7)),
        )
        for words, wanted in literals:
            row = case(*words)
            status, after = adapter.expected(row)
            self.assertEqual(status, 0)
            self.assertEqual(after[:4], list(words))
            complete = wanted[0].to_bytes(8, "little") + wanted[1].to_bytes(8, "little")
            self.assertEqual(after[4], complete)
            self.assertEqual(bytes(row["args"][4]), b"\xa5" * 16)
        EVIDENCE["facts"]["packed_output_is_two_exact_little_u64_fields"] = True

    def test_u32_aliases_are_retained_raw_and_full_u64_mask_is_not_truncated(self):
        triples = ((100, 1, 11), (0, 0, 0), (U32, 1, 1),
                   (U32, 0, 2), (1, 63, 0), (1, 64, 0))
        highs = (0, 1 << 32, 1 << 63, U32 << 32)
        for mult, shift, adjustment in triples:
            words = [mult, shift, adjustment, MASK]
            baseline = adapter.expected(case(*words))
            for axis in range(3):
                for high in highs:
                    changed = list(words)
                    changed[axis] |= high
                    row = case(*changed)
                    result, after = adapter.expected(row)
                    self.assertEqual((result, after[4]), (baseline[0], baseline[1][4]))
                    self.assertEqual(row["args"][:4], changed)
                    self.assertEqual(after[:4], changed)
        small = adapter.expected(case(1, 0, 0, U32))[1][4]
        wide = adapter.expected(case(1, 0, 0, 1 << 32))[1][4]
        self.assertNotEqual(small, wide)
        self.assertEqual(int.from_bytes(wide[8:], "little"), 1 << 32)

    def test_every_max_nsecs_refusal_preserves_the_complete_root(self):
        corpus_refusals = 0
        for row in adapter.selected_cases():
            if row["entry"] != reference.MAX_NSECS:
                continue
            status, after = adapter.expected(row)
            if status == EINVAL:
                corpus_refusals += 1
                self.assertEqual(after, row["args"])
                self.assertEqual(bytes(after[4]), bytes(row["args"][4]))
        self.assertGreater(corpus_refusals, 0)
        explicit = 0
        for length in (0, 1, 7, 8, 15, 16, 17, 31, 32, 64):
            for words in ((0, 0, 0, MASK), (1, 64, 0, MASK),
                          (U32, 0, 1, MASK), (0, U32, 0, MASK)):
                row = case(*words, length=length)
                self.assertEqual(adapter.expected(row), (EINVAL, row["args"]))
                explicit += 1
            if length != 16:
                row = case(100, 1, 11, MASK, length)
                self.assertEqual(adapter.expected(row), (EINVAL, row["args"]))
                explicit += 1
        EVIDENCE["facts"]["max_nsecs_refusals"] = {
            "original_corpus": corpus_refusals, "independent_cases": explicit,
            "no_native_error_order_credit": True}

    def test_eight_alignment_plan_repeats_scalar_cases_without_alignment_credit(self):
        rows = adapter.selected_cases()
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        counts = Counter(row["entry"] for row in rows)
        self.assertEqual(dict(counts), ENTRY_COUNTS)
        planned = {name: count * 8 for name, count in counts.items()}
        self.assertEqual(planned, {reference.ADJUST: 264, reference.RAW_DELTA: 1672,
                                   reference.MAX_NSECS: 37344})
        self.assertEqual(sum(planned.values()), 39280)
        view_rows = [row for row in rows if row["entry"] == reference.MAX_NSECS]
        roots = sum(32 + alignment + len(row["args"][4]) + 32
                    for alignment in adapter.PLANNED_ALIGNMENTS for row in view_rows)
        EVIDENCE["facts"]["future_native_plan_only"] = {
            "alignments": list(adapter.PLANNED_ALIGNMENTS), "calls": 39280,
            "entry_calls": planned, "journal_events": 78560,
            "view_calls": 37344, "repeated_scalar_calls": 1936,
            "scalar_calls_have_no_physical_alignment_credit": True,
            "complete_view_root_guard_bytes_to_compare": roots,
            "actual_native_calls_in_source_controls": 0}

    def test_all_sixteen_data_pins_and_model_identities_are_exact(self):
        tree = ast.parse((ROOT / AUTHOR).read_bytes())
        assignments = [node for node in tree.body if isinstance(node, ast.Assign)
                       and any(isinstance(target, ast.Name) and target.id == "PINS"
                               for target in node.targets)]
        self.assertEqual(len(assignments), 1)
        self.assertIsInstance(assignments[0].value, ast.List)
        pins = ast.literal_eval(assignments[0].value)
        self.assertEqual(tuple(pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(pins), 16)
        self.assertEqual(len({pin["path"] for pin in pins}), 16)
        self.assertEqual(sum(pin["path"].startswith("tests/linux_reference/") for pin in pins), 11)
        expected_paths = {ROOT / pin["path"] for pin in pins}
        self.assertEqual(adapter.author_data_paths(ROOT, component=adapter.COMPONENT), expected_paths)
        for relative, wanted in MODEL_IDENTITIES.items():
            self.assertEqual(identity((ROOT / relative).read_bytes()), wanted)
            self.assertEqual(stat.S_IMODE((ROOT / relative).stat().st_mode), 0o644)
        source = (ROOT / "src/linux_clocksource_limits_v1.hepta").read_bytes()
        abi = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(identity(source),
                         (abi["source_identity"]["bytes"], abi["source_identity"]["sha256"],
                          abi["source_identity"]["git_blob"]))
        lock = json.loads((ROOT / abi["linux_reference"]["lock"]).read_bytes())
        self.assertEqual(lock["commit"], abi["linux_reference"]["commit"])
        EVIDENCE["facts"]["explicit_data_pin_paths"] = sorted(pin["path"] for pin in pins)

    def test_other_components_take_empty_branch_before_any_io(self):
        class InvalidRoot:
            def __fspath__(self):
                raise AssertionError("other component must not convert or read this root")
        for name in ("values", "arithmetic", "timeval", "calendar", "predicates", "jiffies",
                     "ktime", "ktime_scalars", "ktime_order", "ktime_set", "ktime_add_safe",
                     "ktime_delta", "clocksource_delta", "clocksource_cyc2ns",
                     "clock_mult_shift", "clocksource_elapsed", "unknown"):
            self.assertEqual(adapter.author_data_paths(InvalidRoot(), component=name), set())

    def test_pin_hash_size_mode_path_and_file_type_refusals(self):
        root = OUTPUT / "pin-control"
        self.assertFalse(root.exists())
        root.mkdir(mode=0o700)
        self.assertEqual(root.resolve(strict=True), root)
        path = root / "input.bin"
        raw = b"clocksource-limits-source-data\n"
        path.write_bytes(raw); path.chmod(0o644)
        (root / "input.original.bin").write_bytes(raw)
        (root / "input.original.bin").chmod(0o644)
        length, sha, git = identity(raw)
        pin = {"path": "input.bin", "bytes": length, "sha256": sha,
               "git_blob": git, "mode": 0o644}
        self.assertEqual(adapter._checked_pin(root, pin), path)
        for key, changed in (("bytes", length + 1), ("sha256", "0" * 64),
                             ("git_blob", "0" * 40), ("mode", 0o600)):
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, key: changed})
            EVIDENCE["pin_refusals"].append(key)
        for invalid in (str(path), "../input.bin"):
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": invalid})
            EVIDENCE["pin_refusals"].append(invalid)
        link = root / "link.bin"
        link.symlink_to(path)
        try:
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root, {**pin, "path": "link.bin"})
        finally:
            link.unlink()
        (root / "directory").mkdir()
        with self.assertRaises(AssertionError):
            adapter._checked_pin(root, {**pin, "path": "directory"})
        EVIDENCE["pin_refusals"].extend(("symlink", "directory"))
        path.write_bytes(raw[:-1] + b"!")
        with self.assertRaises(AssertionError):
            adapter._checked_pin(root, pin)
        EVIDENCE["pin_refusals"].append("changed-original-byte")
        EVIDENCE["facts"]["refusal_fixtures"] = {
            "original_hex": raw.hex(), "changed_hex": path.read_bytes().hex(),
            "directory": str(root), "symlink_removed_by_absolute_path": not link.is_symlink()}

    def test_invalid_python_carriers_are_not_native_errno_observations(self):
        malformed = [None, 1, b"x", [], [0, 0], [0] * 4, [0] * 6]
        for bad in (-1, 1 << 64, True, 1.0):
            malformed.append([bad])
            for index in range(4):
                row = [1, 0, 0, MASK, bytes(16)]
                row[index] = bad
                malformed.append(row)
        for payload in (16, None, [0] * 16, memoryview(bytes(32))[::2],
                        memoryview(bytes(16)).cast("I"),
                        memoryview(bytes(16)).cast("B", (4, 4))):
            malformed.append([1, 0, 0, MASK, payload])
        for index, args in enumerate(malformed):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
            EVIDENCE["python_refusals"].append({"index": index, "carrier": repr(args)})
        for length in (0, 1, 15, 16, 17, 64):
            copied = adapter.clone_args([1, 0, 0, MASK, bytes(length)])
            self.assertEqual(len(copied[4]), length)
        EVIDENCE["facts"]["carrier_rejections_are_not_linux_errno"] = len(malformed)

    def test_adapter_imports_functions_and_expected_route_are_source_only(self):
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module)
        self.assertEqual(names, {"__future__", "hashlib", "json", "pathlib", "stat",
                                "linux_clocksource_limits_v1_cases",
                                "linux_clocksource_limits_v1_reference"})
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
        self.assertEqual(adapter.COMPONENT, "clocksource_limits")

if __name__ == "__main__":
    unittest.main()
