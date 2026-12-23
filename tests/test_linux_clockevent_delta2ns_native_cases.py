"""Pure data and ABI-compatibility controls for clockevent native-case mapping.

No original nineteen-test suite, HIA interpreter, compiler, decoder, generic
runner, shared helper or machine subject is imported or executed.
"""
import ast
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import stat
import unittest
import linux_clockevent_delta2ns_native_cases as adapter
import linux_clockevent_delta2ns_v1_cases as original
import linux_clockevent_delta2ns_v1_reference as reference

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = Path(os.environ["HEPTA_CLOCKEVENT_ADAPTER_OUTPUT"])
assert OUTPUT.is_absolute() and OUTPUT.resolve() == OUTPUT and OUTPUT.is_dir()
MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
EINVAL = (1 << 64) - 22
EVIDENCE = {"vectors": [], "facts": {}, "pin_refusals": [], "python_refusals": []}
ABI = "compatibility/native-linux-clockevent-delta2ns-v1-abi.json"
AUTHOR = "tools/author_linux_clockevent_delta2ns_v1.py"
ADAPTER = "tests/linux_clockevent_delta2ns_native_cases.py"
LOCK = "compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json"
AUTHOR_PARENT = "tests/fixtures/linux_clockevent_delta2ns_native/author.parent.py.txt"
ABI_PARENT = "tests/fixtures/linux_clockevent_delta2ns_native/abi.parent.json"
LITERALS = "tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt"
MODEL_IDENTITIES = {
    "tests/linux_clockevent_delta2ns_v1_cases.py": [
        3137,
        "68a3802482ff8be301cd7a8d502d7885b3b64676de98884dd5f2e97156ea7de1",
        "67d3d51ee5e54bf96b8bb1f59125afd1f0d24a20"
    ],
    "tests/linux_clockevent_delta2ns_v1_reference.py": [
        1235,
        "ae41d8a7b0dd37f5dd3e38a100b0abe601a9e3c4cceefc6bc4a9bc66560f26f2",
        "c314eac154549043ee99ef0d2e8fd12d8a5a1a58"
    ]
}
PARENT_IDENTITIES = {
    "author": {
        "bytes": 27964,
        "git_blob": "f88bd87b9295fa5c1dc96b87937b5ef0e4d7d062",
        "mode": 420,
        "sha256": "97bd5fce811320090bbb19ba6ab5e1f08d369bfc4215de4feed73121b540600d"
    },
    "abi": {
        "bytes": 3901,
        "git_blob": "608398168471648b393e608cb3a1a76b44fc3b0f",
        "mode": 420,
        "sha256": "ebd294eab04ab7d584b87ae97c249958b369e5ba2d4f80a31ca879269c3829b6"
    }
}
ENTRY_COUNTS = {reference.MINIMUM: 2238, reference.BOUND: 5040}

def identity(raw):
    return (len(raw), hashlib.sha256(raw).hexdigest(),
            hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest())

def encoded(args):
    return [{"word": value} if type(value) is int else {"hex": bytes(value).hex()}
            for value in args]

def case(entry=reference.BOUND, latch=7001, mult=7, shift=0, ismax=0, length=16):
    words = [latch, mult, shift]
    if entry == reference.BOUND:
        words.append(ismax)
    elif entry != reference.MINIMUM:
        raise ValueError("fixed export")
    return {"id": "independent-literal", "entry": entry,
            "args": [*words, bytearray(b"\xa5" * length)], "output_index": len(words)}

def json_assignment(raw, name):
    tree = ast.parse(raw)
    choices = [node for node in tree.body if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == name
                       for target in node.targets)]
    assert len(choices) == 1
    node = choices[0]
    value = node.value
    if name == "PINS":
        assert isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
        assert value.func.id == "tuple" and len(value.args) == 1 and not value.keywords
        value = value.args[0]
    assert isinstance(value, ast.Call) and isinstance(value.func, ast.Attribute)
    assert isinstance(value.func.value, ast.Name) and value.func.value.id == "json"
    assert value.func.attr == "loads" and len(value.args) == 1 and not value.keywords
    literal = ast.literal_eval(value.args[0])
    assert type(literal) is str
    return node, literal, json.loads(literal)

def compatible_bytes(parent_author, parent_abi, current_author, current_abi):
    """Check the complete old/new files without executing either parent."""
    old = json.loads(parent_abi)
    new = json.loads(current_abi)
    alias = {"commit": old["linux_commit"], "lock": old["linux_source_lock"]}
    assert "linux_reference" not in old and new["linux_reference"] == alias
    assert new == {**old, "linux_reference": alias}
    assert new["expected_object"]["metadata_bytes"] == 32 + 320 * 2 == 672
    old_line = '  "linux_source_lock": ' + json.dumps(alias["lock"]) + ",\n"
    alias_lines = ('  "linux_reference": {\n'
                   '    "commit": ' + json.dumps(alias["commit"]) + ",\n"
                   '    "lock": ' + json.dumps(alias["lock"]) + "\n  },\n")
    assert parent_abi.count(old_line.encode()) == 1
    assert current_abi == parent_abi.replace(old_line.encode(),
                                            (alias_lines + old_line).encode(), 1)
    parent_node, parent_literal, parent_value = json_assignment(parent_author, "ABI_BASE")
    current_node, current_literal, current_value = json_assignment(current_author, "ABI_BASE")
    assert parent_value == old and current_value == new
    assert parent_node.lineno == parent_node.end_lineno == current_node.lineno == current_node.end_lineno
    marker = '"linux_source_lock":' + json.dumps(alias["lock"])
    assert parent_literal.count(marker) == 1
    expected_literal = parent_literal.replace(
        marker, marker + ',"linux_reference":' + json.dumps(alias, separators=(",", ":")), 1)
    assert current_literal == expected_literal
    lines = parent_author.splitlines(keepends=True)
    old_source_line = lines[parent_node.lineno - 1]
    expected_source_line = ("ABI_BASE=json.loads(" + json.dumps(expected_literal) + ")\n").encode()
    assert parent_author.count(old_source_line) == 1
    assert current_author == parent_author.replace(old_source_line, expected_source_line, 1)
    return alias

class ClockeventNativeAdapterTests(unittest.TestCase):
    def test_exact_two_view_exports_and_one_object_metadata(self):
        abi = json.loads((ROOT / ABI).read_bytes())
        self.assertEqual(abi["profile"], "hepta.hia.program.disjoint.v1")
        self.assertEqual((abi["export_count"], abi["import_count"], abi["imports"]), (2, 0, []))
        self.assertEqual(adapter.EXPORTS, (reference.MINIMUM, reference.BOUND))
        wanted = (
            (reference.MINIMUM, [1, 1, 1, 7],
             ["raw_latch:u64", "raw_mult:u64", "raw_shift:u64", "output:mutbuf"], 5),
            (reference.BOUND, [1, 1, 1, 1, 7],
             ["raw_latch:u64", "raw_mult:u64", "raw_shift:u64",
              "raw_ismax:u64", "output:mutbuf"], 6),
        )
        self.assertEqual(tuple(row["name"] for row in abi["exports"]), adapter.EXPORTS)
        records = []
        for row, (name, codes, names, words) in zip(abi["exports"], wanted):
            self.assertEqual(row["name"], name)
            self.assertEqual(row["parameter_codes"], codes)
            self.assertEqual(row["parameters"], names)
            self.assertEqual((row["result_code"], row["result"], row["effect_mask"],
                              row["metadata_contract"], row["scalar_register_words"]),
                             (1, "u64", 12, 1, words))
            self.assertEqual(sum(2 if code == 7 else 1 for code in codes), words)
            records.append([name, 2, codes, 1, 12, words, 0, 1])
        self.assertEqual(abi["source_counts"], {"functions": 3, "blocks": 21, "instructions": 152})
        self.assertEqual(abi["output_bytes"], 16)
        self.assertEqual([(row["name"], row["offset"], row["bytes"])
                          for row in abi["output_fields"]],
                         [("nanoseconds", 0, 8), ("corrected_mult", 8, 8)])
        self.assertEqual(abi["expected_object"]["metadata_bytes"],
                         32 + 320 * len(records))
        self.assertEqual(abi["expected_object"]["metadata_bytes"], 672)
        EVIDENCE["facts"]["ordinary_records"] = records
        EVIDENCE["facts"]["one_object_two_records_metadata_bytes"] = 672

    def test_full_original_corpus_labels_fields_order_and_owned_payloads(self):
        before, mapped = original.cases(), adapter.selected_cases()
        self.assertEqual((len(before), len(mapped)), (7278, 7278))
        self.assertEqual(len({row["id"] for row in mapped}), 7278)
        self.assertEqual(dict(Counter(row["entry"] for row in mapped)), ENTRY_COUNTS)
        payload_ids = set()
        for index, (left, right) in enumerate(zip(before, mapped)):
            self.assertIsNot(left, right)
            self.assertEqual(set(left), {"id", "export", "values", "output_length"})
            self.assertEqual(set(right), set(left) | {"entry", "args", "output_index"})
            self.assertEqual({name: right[name] for name in left}, left)
            self.assertIsNot(right["values"], left["values"])
            self.assertEqual(right["entry"], left["export"])
            self.assertEqual(right["args"][:-1], left["values"])
            self.assertEqual(right["output_index"], len(left["values"]))
            self.assertEqual(len(right["args"]), len(left["values"]) + 1)
            self.assertIs(type(right["args"][-1]), bytearray)
            self.assertEqual(len(right["args"][-1]), left["output_length"])
            self.assertEqual(bytes(right["args"][-1]),
                             bytes((109 + 17 * index + 29 * offset) & 255
                                   for offset in range(left["output_length"])))
            payload_ids.add(id(right["args"][-1]))
        self.assertEqual(len(payload_ids), 7278)
        first_original = dict(before[0])
        mapped[0]["args"][-1][0] ^= 1
        mapped[0]["values"][0] = MASK
        self.assertEqual(before[0], first_original)
        again = adapter.selected_cases()
        self.assertEqual(again[0]["values"], before[0]["values"])
        self.assertNotEqual(again[0]["args"][-1], mapped[0]["args"][-1])
        stimuli = [json.dumps([row["export"], row["values"], row["output_length"]])
                   for row in before]
        self.assertLess(len(set(stimuli)), len(before))
        EVIDENCE["facts"]["original_corpus"] = {
            "rows": 7278, "unique_labels": 7278, "entry_counts": ENTRY_COUNTS,
            "duplicate_stimuli_retained": len(before) - len(set(stimuli))}

    def test_complete_model_matrix_full_words_outputs_and_refusal_preservation(self):
        observations = []
        for row in adapter.selected_cases():
            before = encoded(row["args"])
            result, replacement = reference.evaluate(
                row["export"], tuple(row["values"]), row["output_length"])
            expected_after = adapter.clone_args(row["args"])
            if result == 0:
                expected_after[-1][:] = replacement
            actual, after = adapter.expected(row)
            self.assertEqual((actual, after), (result, expected_after))
            self.assertEqual(encoded(row["args"]), before)
            self.assertIs(type(actual), int)
            self.assertIn(actual, (0, EINVAL))
            self.assertEqual(after[:-1], row["args"][:-1])
            self.assertIsNot(after, row["args"])
            self.assertIsNot(after[-1], row["args"][-1])
            self.assertIs(type(after[-1]), bytearray)
            self.assertEqual(len(after[-1]), row["output_length"])
            if actual == EINVAL:
                self.assertIsNone(replacement)
                self.assertEqual(encoded(after), before)
            observations.append({"id": row["id"], "export": row["export"], "entry": row["entry"],
                                 "original_values": row["values"], "output_length": row["output_length"],
                                 "output_index": row["output_index"], "arguments_before": before,
                                 "return_u64": actual, "arguments_after": encoded(after)})
        self.assertEqual(len(observations), 7278)
        EVIDENCE["vectors"][:] = observations
        EVIDENCE["facts"]["actual_native_calls_in_source_controls"] = 0

    def test_clone_keeps_all_scalar_bits_and_never_aliases_output_carriers(self):
        for arity in (3, 4):
            words = [MASK, (1 << 63) + 1, (1 << 32) + 63, MASK - 1][:arity]
            for payload in (b"abcdefghijklmnop", bytearray(b"abcdefghijklmnop"),
                            memoryview(b"abcdefghijklmnop")):
                args = [*words, payload]
                copied = adapter.clone_args(args)
                self.assertEqual(copied[:-1], words)
                self.assertIs(type(copied[-1]), bytearray)
                copied[-1][0] ^= 255
                self.assertEqual(bytes(payload), b"abcdefghijklmnop")
        complete = bytearray(b"L" * 35 + b"P" * 16 + b"R" * 32)
        frozen = bytes(complete)
        view = memoryview(complete)[35:51]
        copied = adapter.clone_args([MASK, MASK, MASK, MASK, view])
        copied[-1][:] = bytes(16)
        self.assertEqual(bytes(complete), frozen)
        EVIDENCE["facts"]["clone_guard_check_is_python_data_only"] = True

    def test_full_sixteen_byte_literal_outputs_and_correction_word(self):
        source = ast.parse((ROOT / LITERALS).read_bytes())
        self.assertEqual(len(source.body), 1)
        goldens = ast.literal_eval(source.body[0].value)
        self.assertEqual(len(goldens), 18)
        observations = []
        for label, latch, mult, shift, ismax, ns, corrected in goldens:
            entries = (reference.BOUND, reference.MINIMUM) if ismax == 0 else (reference.BOUND,)
            wanted = ns.to_bytes(8, "little") + corrected.to_bytes(8, "little")
            self.assertEqual(len(wanted), 16)
            for entry in entries:
                row = case(entry, latch, mult, shift, ismax)
                status, after = adapter.expected(row)
                self.assertEqual((status, bytes(after[-1])), (0, wanted), (label, entry))
                self.assertEqual(bytes(row["args"][-1]), b"\xa5" * 16)
                self.assertEqual(after[:-1], row["args"][:-1])
                observations.append({"label": label, "entry": entry, "output_hex": wanted.hex()})
        EVIDENCE["facts"]["literal_output_observations"] = observations

    def test_raw_high_bits_full_latch_and_noncanonical_truth_are_preserved(self):
        for entry in adapter.EXPORTS:
            for mult, shift in ((0, 0), (7, 0), (8, 3), (9, 3), (U32, 63), (1, 64)):
                baseline = adapter.expected(case(entry, 7001, mult, shift, 1 << 32))
                for high in (1 << 32, 1 << 63, U32 << 32):
                    changed = case(entry, 7001, mult | high, shift | high, 1 << 32)
                    status, after = adapter.expected(changed)
                    self.assertEqual((status, after[-1]), (baseline[0], baseline[1][-1]))
                    self.assertEqual(after[:-1], changed["args"][:-1])
        truth_outputs = []
        for value in (1, 2, 1 << 32, 1 << 63, MASK):
            row = case(reference.BOUND, 7001, 7, 0, value)
            status, after = adapter.expected(row)
            self.assertEqual((status, int.from_bytes(after[-1][:8], "little")), (0, 1000))
            self.assertEqual(after[3], value)
            truth_outputs.append(encoded(after))
        minimum = adapter.expected(case(reference.MINIMUM, 7001, 7, 0))[1][-1]
        self.assertEqual(int.from_bytes(minimum[:8], "little"), 1001)
        wide = adapter.expected(case(reference.MINIMUM, 1 << 32, 1, 0))[1][-1]
        self.assertEqual(int.from_bytes(wide[:8], "little"), 1 << 32)
        EVIDENCE["facts"]["truthy_full_word_observations"] = truth_outputs

    def test_shape_and_shift_refusals_keep_every_output_byte(self):
        observed = 0
        for row in adapter.selected_cases():
            status, after = adapter.expected(row)
            if status == EINVAL:
                observed += 1
                self.assertEqual(encoded(after), encoded(row["args"]))
        self.assertGreater(observed, 0)
        independent = 0
        for entry in adapter.EXPORTS:
            for length in (0, 1, 7, 8, 15, 17, 24, 31, 32, 64):
                for shift in (0, 63, 64, MASK):
                    row = case(entry, MASK, 0, shift, MASK, length)
                    self.assertEqual(adapter.expected(row), (EINVAL, row["args"]))
                    independent += 1
            for shift in (64, U32, MASK):
                row = case(entry, MASK, 0, shift, MASK, 16)
                self.assertEqual(adapter.expected(row), (EINVAL, row["args"]))
                independent += 1
        EVIDENCE["facts"]["refusals"] = {
            "original_corpus": observed, "independent_cases": independent,
            "source_suite_reruns": 0, "native_error_order_credit": False}

    def test_eight_alignment_plan_is_explicit_and_has_zero_execution_credit(self):
        rows = adapter.selected_cases()
        self.assertEqual(adapter.PLANNED_ALIGNMENTS, tuple(range(8)))
        counts = Counter(row["entry"] for row in rows)
        self.assertEqual(dict(counts), ENTRY_COUNTS)
        planned = {name: count * 8 for name, count in counts.items()}
        self.assertEqual(planned, {reference.MINIMUM: 17904, reference.BOUND: 40320})
        self.assertEqual(sum(planned.values()), 58224)
        roots = sum(32 + alignment + len(row["args"][-1]) + 32
                    for alignment in adapter.PLANNED_ALIGNMENTS for row in rows)
        EVIDENCE["facts"]["future_native_plan_only"] = {
            "alignments": list(adapter.PLANNED_ALIGNMENTS), "calls": 58224,
            "entry_calls": planned, "journal_events": 116448,
            "view_calls": 58224, "scalar_only_calls": 0,
            "complete_view_root_guard_bytes_to_compare": roots,
            "actual_native_calls_in_source_controls": 0}

    def test_all_thirteen_author_pins_and_explicit_linux_lock_subset(self):
        _, _, pins = json_assignment((ROOT / AUTHOR).read_bytes(), "PINS")
        self.assertEqual(tuple(pins), adapter.AUTHOR_DATA_PINS)
        self.assertEqual(len(pins), 13)
        by_path = {pin["path"]: pin for pin in pins}
        self.assertEqual(len(by_path), 13)
        expected_paths = {ROOT / name for name in by_path}
        self.assertEqual(adapter.author_data_paths(ROOT, component=adapter.COMPONENT), expected_paths)
        abi = json.loads((ROOT / ABI).read_bytes())
        lock = json.loads((ROOT / abi["linux_reference"]["lock"]).read_bytes())
        self.assertEqual(abi["linux_reference"],
                         {"commit": abi["linux_commit"], "lock": abi["linux_source_lock"]})
        self.assertEqual(lock["commit"], abi["linux_reference"]["commit"])
        self.assertEqual(len(lock["files"]), 11)
        linux = set()
        for row in lock["files"]:
            local = row["local_path"]
            self.assertEqual(row["path"], local)
            self.assertNotIn(local, linux)
            linux.add(local)
            pin = by_path[local]
            self.assertEqual({key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                             {key: pin[key] for key in ("bytes", "sha256", "git_blob", "mode")})
            raw = (ROOT / local).read_bytes()
            self.assertEqual(identity(raw), (pin["bytes"], pin["sha256"], pin["git_blob"]))
            self.assertEqual(stat.S_IMODE((ROOT / local).stat().st_mode), pin["mode"])
        non_linux = set(by_path) - linux
        self.assertEqual(non_linux, {"compatibility/hia-link-disjoint-toolchain-lock.json",
                                    "src/linux_clock_mult_shift_v1.hepta"})
        for relative, wanted in MODEL_IDENTITIES.items():
            self.assertEqual(identity((ROOT / relative).read_bytes()), tuple(wanted))
            self.assertEqual(stat.S_IMODE((ROOT / relative).stat().st_mode), 0o644)
        source = (ROOT / abi["source"]).read_bytes()
        self.assertEqual(identity(source), (abi["source_identity"]["bytes"],
                                          abi["source_identity"]["sha256"],
                                          abi["source_identity"]["git_blob"]))
        EVIDENCE["facts"]["explicit_data_pin_paths"] = sorted(by_path)
        EVIDENCE["facts"]["linux_pin_selection"] = {
            "rule": "complete lock.files local_path plus bytes/SHA/Git/mode identities",
            "linux_paths": sorted(linux), "non_linux_paths": sorted(non_linux),
            "repository_field_filter_used": False}

    def test_other_components_take_empty_branch_before_root_conversion_or_io(self):
        class InvalidRoot:
            def __fspath__(self):
                raise AssertionError("other component must not read or convert this root")
        for name in ("values", "arithmetic", "timeval", "calendar", "predicates", "jiffies",
                     "ktime", "ktime_scalars", "ktime_order", "ktime_set", "ktime_add_safe",
                     "ktime_delta", "clocksource_delta", "clocksource_cyc2ns",
                     "clock_mult_shift", "clocksource_limits", "clocksource_elapsed", "unknown"):
            self.assertEqual(adapter.author_data_paths(InvalidRoot(), component=name), set())
    def test_pin_hash_size_mode_path_and_file_type_refusals(self):
        root = OUTPUT / "pin-control"
        self.assertFalse(root.exists())
        root.mkdir(mode=0o700)
        self.assertEqual(root.resolve(strict=True), root)
        path = root / "input.bin"
        raw = b"clockevent-source-data\n"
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
        malformed = [None, 1, b"x", [], [0], [0, 0], [0] * 3, [0] * 4,
                     [0] * 5, [0] * 6]
        for bad in (-1, 1 << 64, True, 1.0):
            for arity in (3, 4):
                for index in range(arity):
                    row = [*([1] * arity), bytes(16)]
                    row[index] = bad
                    malformed.append(row)
        for payload in (16, None, [0] * 16, memoryview(bytes(32))[::2],
                        memoryview(bytes(16)).cast("I"),
                        memoryview(bytes(16)).cast("B", (4, 4))):
            for arity in (3, 4):
                malformed.append([*([1] * arity), payload])
        for index, args in enumerate(malformed):
            with self.assertRaises(ValueError):
                adapter.clone_args(args)
            EVIDENCE["python_refusals"].append({"index": index, "carrier": repr(args)})
        for arity in (3, 4):
            for length in (0, 1, 15, 16, 17, 64):
                copied = adapter.clone_args([*([1] * arity), bytes(length)])
                self.assertEqual(len(copied[-1]), length)
        for entry, arguments, output_index in (
                ("unknown", [1, 1, 1, bytes(16)], 3),
                (reference.MINIMUM, [1, 1, 1, 1, bytes(16)], 4),
                (reference.BOUND, [1, 1, 1, bytes(16)], 3),
                (reference.BOUND, [1, 1, 1, 1, bytes(16)], 3)):
            with self.assertRaises(ValueError):
                adapter.expected({"entry": entry, "args": arguments,
                                  "output_index": output_index})
            EVIDENCE["python_refusals"].append({
                "mapping": [entry, encoded(arguments), output_index]})
        EVIDENCE["facts"]["carrier_rejections_are_not_linux_errno"] = len(malformed) + 4

    def test_adapter_imports_and_reference_call_are_explicit(self):
        tree = ast.parse((ROOT / ADAPTER).read_bytes())
        names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module)
        self.assertEqual(names, {"__future__", "hashlib", "json", "pathlib", "stat",
                                "linux_clockevent_delta2ns_v1_cases",
                                "linux_clockevent_delta2ns_v1_reference"})
        functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
        self.assertEqual(set(functions), {"clone_args", "selected_cases", "expected",
                                         "_checked_pin", "author_data_paths"})
        calls = [node for node in ast.walk(functions["expected"]) if isinstance(node, ast.Call)
                 and isinstance(node.func, ast.Attribute)
                 and isinstance(node.func.value, ast.Name)
                 and node.func.value.id == "source_reference"]
        self.assertEqual(len(calls), 1)
        self.assertEqual(ast.unparse(calls[0]),
                         "source_reference.evaluate(entry, tuple(arguments[:-1]), len(arguments[-1]))")
        forbidden = {"eval", "exec", "__import__", "compile", "CDLL", "Popen", "system"}
        direct = {node.func.id for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(direct & forbidden)
        self.assertEqual(adapter.COMPONENT, "clockevent_delta2ns")

    def test_minimum_adapter_matches_bound_false_and_preserves_strict_rounding_examples(self):
        comparisons = 0
        for latch, mult, shift in (
                (0, 0, 0), (7001, 7, 0), (MASK - 2, 3, 0), (MASK - 3, 3, 0),
                (3, 7, 63), (1, 1, 63), (2, 1, 63), (1126, 9, 3),
                (MASK, MASK, MASK), (1 << 32, 1, 0)):
            first = case(reference.MINIMUM, latch, mult, shift)
            second = case(reference.BOUND, latch, mult, shift, 0)
            status0, after0 = adapter.expected(first)
            status1, after1 = adapter.expected(second)
            self.assertEqual((status0, after0[-1]), (status1, after1[-1]))
            self.assertEqual(after0[:-1], [latch, mult, shift])
            self.assertEqual(after1[:-1], [latch, mult, shift, 0])
            comparisons += 1
        low = adapter.expected(case(reference.BOUND, 1126, 9, 3, 0))[1][-1]
        high = adapter.expected(case(reference.BOUND, 1126, 9, 3, 1 << 63))[1][-1]
        self.assertEqual((int.from_bytes(low[:8], "little"),
                          int.from_bytes(high[:8], "little")), (1001, 1000))
        EVIDENCE["facts"]["pure_public_private_model_comparisons"] = comparisons
        EVIDENCE["facts"]["original_hia_or_vm_executions_in_adapter_controls"] = 0

    def test_abi_adds_only_linux_reference_and_preserves_full_parent_fields(self):
        parent_author = (ROOT / AUTHOR_PARENT).read_bytes()
        parent_abi = (ROOT / ABI_PARENT).read_bytes()
        current_author = (ROOT / AUTHOR).read_bytes()
        current_abi = (ROOT / ABI).read_bytes()
        for name, raw in (("author", parent_author), ("abi", parent_abi)):
            pin = PARENT_IDENTITIES[name]
            self.assertEqual(identity(raw), (pin["bytes"], pin["sha256"], pin["git_blob"]))
        for name in (AUTHOR_PARENT, ABI_PARENT):
            self.assertEqual(stat.S_IMODE((ROOT / name).stat().st_mode), 0o644)
        alias = compatible_bytes(parent_author, parent_abi, current_author, current_abi)
        value = json.loads(current_abi)
        self.assertEqual(alias, {"commit": value["linux_commit"], "lock": value["linux_source_lock"]})
        self.assertEqual(value["expected_object"]["metadata_bytes"],
                         32 + 320 * len(value["exports"]))
        mutants = []
        removed = dict(value); removed.pop("linux_reference")
        mutants.append(("missing-alias", removed))
        bad_commit = json.loads(current_abi); bad_commit["linux_reference"]["commit"] = "0" * 40
        mutants.append(("alias-commit", bad_commit))
        bad_lock = json.loads(current_abi); bad_lock["linux_reference"]["lock"] = "wrong.json"
        mutants.append(("alias-lock", bad_lock))
        other_field = json.loads(current_abi); other_field["output_bytes"] = 8
        mutants.append(("changed-other-field", other_field))
        metadata = json.loads(current_abi); metadata["expected_object"]["metadata_bytes"] = 704
        mutants.append(("per-record-header-double-count", metadata))
        for label, changed in mutants:
            raw = (json.dumps(changed, sort_keys=True, indent=2) + "\n").encode()
            with self.assertRaises((AssertionError, KeyError)):
                compatible_bytes(parent_author, parent_abi, current_author, raw)
        EVIDENCE["facts"]["abi_compatibility"] = {
            "only_added_field": "linux_reference", "legacy_fields_preserved": True,
            "complete_parent_abi": PARENT_IDENTITIES["abi"],
            "independent_one_object_metadata_bytes": 672,
            "synthetic_refusals": [label for label, _ in mutants]}

    def test_author_whole_file_single_literal_inverse_and_canonical_verify(self):
        import author_linux_clockevent_delta2ns_v1 as author
        parent_author = (ROOT / AUTHOR_PARENT).read_bytes()
        parent_abi = (ROOT / ABI_PARENT).read_bytes()
        current_author = (ROOT / AUTHOR).read_bytes()
        current_abi = (ROOT / ABI).read_bytes()
        compatible_bytes(parent_author, parent_abi, current_author, current_abi)
        self.assertEqual(author.canonical(author.ABI_BASE), current_abi)
        self.assertEqual(author.ABI_BASE["linux_reference"],
                         {"commit": author.ABI_BASE["linux_commit"],
                          "lock": author.ABI_BASE["linux_source_lock"]})
        result = author.verify(ROOT)
        self.assertEqual(result["status"], "PASS_SOURCE_IDENTITY")
        self.assertEqual((result["pins"], result["linux_files"], result["machine_execution"]),
                         (13, 11, 0))
        self.assertEqual(result["source_counts"], {"functions": 3, "blocks": 21, "instructions": 152})
        self.assertEqual(result["source"], author.ABI_BASE["source_identity"])
        current_lines = current_author.splitlines(keepends=True)
        parent_lines = parent_author.splitlines(keepends=True)
        self.assertEqual(len(current_lines), len(parent_lines))
        changed = [index for index, pair in enumerate(zip(current_lines, parent_lines))
                   if pair[0] != pair[1]]
        self.assertEqual(len(changed), 1)
        self.assertTrue(current_lines[changed[0]].startswith(b"ABI_BASE=json.loads("))
        bad = current_author.replace(b"def verify(root):", b"def verify(other_root):", 1)
        self.assertNotEqual(bad, current_author)
        with self.assertRaises(AssertionError):
            compatible_bytes(parent_author, parent_abi, bad, current_abi)
        EVIDENCE["facts"]["author_compatibility"] = {
            "changed_line_numbers": [changed[0] + 1],
            "complete_parent_author": PARENT_IDENTITIES["author"],
            "canonical_verify": result, "parent_data_executed": False,
            "original_nineteen_test_methods_executed": 0}

if __name__ == "__main__":
    unittest.main()
